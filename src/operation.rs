//! Works out what an operation costs: which buckets it charges, and by how
//! much.
use std::collections::HashMap;

use hive_router::{
    GraphQLError,
    executor::response::graphql_error::GraphQLErrorPathSegment,
    graphql_tools::static_graphql::schema::Type,
    plugins::hooks::on_graphql_analysis::OnGraphqlAnalysisHookPayload as Request,
    query_planner::ast::{
        selection_item::SelectionItem,
        selection_set::{FieldSelection, SelectionSet},
        value::Value,
    },
    sonic_rs::{JsonContainerTrait, JsonValueTrait, Value as Variable},
};
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::{
    schema::{ChargeMode, Path, Policy, Rule, nullable},
    store::{Charge, Key, Refund},
};

/// Why an operation could not be planned.
pub enum Error {
    /// The operation uses more distinct buckets than `max_operation_buckets`.
    TooManyBuckets,
    /// The normalized operation doesn't match the policy. This points to a
    /// bug, not a bad request.
    Invalid(&'static str),
}

impl From<&'static str> for Error {
    fn from(reason: &'static str) -> Self {
        Self::Invalid(reason)
    }
}

/// The charges for one operation, with one entry per bucket.
pub struct Plan<'p> {
    /// Charges to the same bucket are merged, so each key appears once.
    pub charges: Vec<Charge<'p>>,
    /// For each charge, the selections that make up its cost. Only filled
    /// for `charge: errors` rules, which refund each selection separately.
    selection_costs: Vec<Vec<SelectionCost>>,
}

/// The cost of one selection, found by its path in the response.
struct SelectionCost {
    /// Response keys from the root, using aliases where given.
    path: Vec<String>,
    cost: u64,
}

/// Lists the charges for the operation in `request`.
///
/// Fields skipped with `@skip` or `@include` cost nothing. Each selection of
/// a limited field costs one unit, or the length of its `arrayLengthField`
/// list. The global rule, if set, adds one unit per operation.
pub fn plan<'p>(
    policy: &'p Policy,
    request: &Request<'_>,
    caller: Key,
    max_buckets: usize,
) -> Result<Plan<'p>, Error> {
    let (kind, selections) = request.filtered_operation_for_plan.parts();
    let mut planner = Planner {
        plan: Plan {
            charges: vec![],
            selection_costs: vec![],
        },
        positions: HashMap::new(),
        caller,
        max_buckets,
        policy,
        path: vec![],
    };
    planner.collect(request, policy.root(kind), selections)?;
    // The global rule counts operations. It doesn't count towards
    // `max_operation_buckets`.
    if let Some(rule) = &policy.global {
        planner.add_charge(bucket_key(caller, rule, []), rule, 1);
    }
    Ok(planner.plan)
}

impl Plan<'_> {
    /// Whether any charge belongs to a `charge: errors` rule.
    pub fn is_refundable(&self) -> bool {
        self.charges
            .iter()
            .any(|c| c.rule.charge == ChargeMode::Errors)
    }

    /// The refunds that depend on the execution result. Owned, so that they
    /// can outlive the request.
    pub fn pending_refunds(&self) -> PendingRefunds {
        let items = self
            .charges
            .iter()
            .zip(&self.selection_costs)
            .filter(|(c, _)| c.rule.charge == ChargeMode::Errors)
            .map(|(c, selections)| {
                let selections = selections
                    .iter()
                    .map(|s| SelectionCost {
                        path: s.path.clone(),
                        cost: s.cost,
                    })
                    .collect();
                (
                    Refund {
                        key: c.key,
                        cost: 0,
                        window: c.rule.window,
                    },
                    selections,
                )
            })
            .collect();
        PendingRefunds { items }
    }
}

/// Charges of `charge: errors` rules, waiting for the execution result.
pub struct PendingRefunds {
    items: Vec<(Refund, Vec<SelectionCost>)>,
}

impl PendingRefunds {
    /// Returns the refunds for every selection that succeeded.
    ///
    /// A selection fails if the response has an error at its path, above it
    /// or below it. An error without a path fails every selection. List
    /// indexes in error paths are ignored, so an error in any list item
    /// fails the whole selection.
    pub fn into_refunds(self, errors: &[GraphQLError]) -> Vec<Refund> {
        let paths: Option<Vec<Vec<&str>>> = errors
            .iter()
            .map(|e| {
                e.path.as_ref().map(|p| {
                    p.segments
                        .iter()
                        .filter_map(|s| match s {
                            GraphQLErrorPathSegment::String(s) => Some(s.as_str()),
                            GraphQLErrorPathSegment::Index(_) => None,
                        })
                        .collect()
                })
            })
            .collect();
        let Some(paths) = paths else {
            return vec![];
        };
        self.items
            .into_iter()
            .filter_map(|(mut refund, selections)| {
                // Comparing up to the shorter path matches errors at, above
                // and below the selection.
                refund.cost = selections
                    .iter()
                    .filter(|s| {
                        !paths
                            .iter()
                            .any(|p| p.iter().zip(&s.path).all(|(a, b)| *a == b.as_str()))
                    })
                    .map(|s| s.cost)
                    .sum();
                (refund.cost > 0).then_some(refund)
            })
            .collect()
    }
}

/// Walks an operation's selections and builds its [`Plan`].
struct Planner<'p> {
    plan: Plan<'p>,
    /// The index of each bucket's charge in `plan.charges`.
    positions: HashMap<Key, usize>,
    caller: Key,
    max_buckets: usize,
    policy: &'p Policy,
    /// Response keys from the root to the current selection.
    path: Vec<String>,
}

impl<'p> Planner<'p> {
    /// Adds the charges for a selection set on the type named `parent`,
    /// then for every selection below it.
    fn collect(
        &mut self,
        req: &Request<'_>,
        parent: &str,
        selections: &SelectionSet,
    ) -> Result<(), Error> {
        let policy = self.policy;
        let is_true =
            |name: &String| req.coerced_variable(name).and_then(|v| v.as_bool()) == Some(true);
        let included = |skip: &Option<String>, include: &Option<String>| {
            !skip.as_ref().is_some_and(is_true) && include.as_ref().is_none_or(is_true)
        };
        for item in &selections.items {
            match item {
                SelectionItem::Field(f) => {
                    if f.name.starts_with("__")
                        || f.omit_from_response
                        || !included(&f.skip_if, &f.include_if)
                    {
                        continue;
                    }
                    let field = policy
                        .field(parent, &f.name)
                        .ok_or("Unknown field in normalized operation")?;
                    self.path.push(f.alias.as_ref().unwrap_or(&f.name).clone());
                    for rule in &field.rules {
                        self.add_rule(rule, f, req)?;
                    }
                    self.collect(req, &field.output_type, &f.selections)?;
                    self.path.pop();
                }
                SelectionItem::InlineFragment(f) if included(&f.skip_if, &f.include_if) => {
                    self.collect(req, &f.type_condition, &f.selections)?;
                }
                SelectionItem::InlineFragment(_) => {}
                SelectionItem::FragmentSpread(_) => {
                    return Err("Unexpanded fragment in normalized operation".into());
                }
            }
        }
        Ok(())
    }

    /// Adds the charge of one rule for one field selection.
    fn add_rule(
        &mut self,
        rule: &'p Rule,
        field: &FieldSelection,
        req: &Request<'_>,
    ) -> Result<(), Error> {
        let mut values = Vec::with_capacity(rule.identities.len());
        for path in &rule.identities {
            let mut value = resolve(path, field, req)
                .map(|v| v.json(req))
                .transpose()?
                .unwrap_or(Json::Null);
            normalize(&mut value, &path.last().unwrap().ty, self.policy);
            values.push(value);
        }
        let key = bucket_key(self.caller, rule, values);
        let cost = rule
            .weight
            .as_ref()
            .and_then(|path| resolve(path, field, req))
            .map_or(1, |value| value.weight().max(1) as u64);
        // Each distinct bucket costs storage and a key in the atomic check.
        // Limit how much work one operation can create before it reaches
        // storage.
        if !self.positions.contains_key(&key) && self.plan.charges.len() == self.max_buckets {
            return Err(Error::TooManyBuckets);
        }
        let pos = self.add_charge(key, rule, cost);
        if rule.charge == ChargeMode::Errors {
            self.plan.selection_costs[pos].push(SelectionCost {
                path: self.path.clone(),
                cost,
            });
        }
        Ok(())
    }

    /// Adds `cost` to the bucket's charge, creating the charge if needed.
    /// Returns the charge's index.
    fn add_charge(&mut self, key: Key, rule: &'p Rule, cost: u64) -> usize {
        if let Some(&pos) = self.positions.get(&key) {
            let charge = &mut self.plan.charges[pos];
            charge.cost = charge.cost.saturating_add(cost);
            return pos;
        }
        let pos = self.plan.charges.len();
        self.positions.insert(key, pos);
        self.plan.charges.push(Charge { key, rule, cost });
        self.plan.selection_costs.push(vec![]);
        pos
    }
}

/// The key of a rule's bucket for one caller and set of normalized identity
/// values.
///
/// The key includes the window, so a reload that changes the window starts
/// new buckets instead of reusing counts from the old window.
pub fn bucket_key(caller: Key, rule: &Rule, values: impl IntoIterator<Item = Json>) -> Key {
    let mut hash = Sha256::new();
    hash.update(caller);
    hash.update(rule.window.as_millis().to_be_bytes());
    hash.update(rule.coordinate.as_bytes());
    for mut value in values {
        value.sort_all_objects();
        hash.update([0]);
        // A JSON value always serializes.
        hash.update(serde_json::to_vec(&value).unwrap());
    }
    hash.finalize().into()
}

/// An argument value, borrowed from the operation or its variables.
///
/// Only the requested path is read. A bulk mutation can be charged by the
/// length of its input list without copying the list.
enum Input<'a> {
    Literal(&'a Value),
    Variable(&'a Variable),
}

/// Looks up a variable reference, or borrows a literal as it is.
fn input<'a>(value: &'a Value, req: &'a Request<'_>) -> Option<Input<'a>> {
    match value {
        Value::Variable(name) => req.coerced_variable(name).map(Input::Variable),
        value => Some(Input::Literal(value)),
    }
}

/// Reads the value at `path` from a field's arguments. Falls back to the
/// schema default at each step. Returns `None` if the value is missing or a
/// step is not an object.
fn resolve<'a>(
    path: &'a Path,
    field: &'a FieldSelection,
    req: &'a Request<'_>,
) -> Option<Input<'a>> {
    let (arg, rest) = path.split_first()?;
    let mut value = field
        .arguments
        .as_ref()
        .and_then(|args| args.get_argument(&arg.name))
        .and_then(|v| input(v, req))
        .or_else(|| arg.default.as_ref().map(Input::Literal))?;
    for part in rest {
        value = match value {
            Input::Literal(Value::Object(obj)) => obj.get(&part.name).and_then(|v| input(v, req)),
            Input::Variable(v) if v.is_object() => v.get(part.name.as_str()).map(Input::Variable),
            _ => return None,
        }
        .or_else(|| part.default.as_ref().map(Input::Literal))?;
    }
    Some(value)
}

impl Input<'_> {
    /// The number of items in a list, or 1 for any other value.
    fn weight(&self) -> usize {
        match self {
            Self::Literal(Value::List(list)) => list.len(),
            Self::Variable(v) => v.as_array().map_or(1, |a| a.len()),
            _ => 1,
        }
    }

    /// Converts the value to JSON, resolving variables inside literals.
    fn json(&self, req: &Request<'_>) -> Result<Json, &'static str> {
        let convert = |v| {
            input(v, req)
                .map(|v| v.json(req))
                .transpose()
                .map(Option::unwrap_or_default)
        };
        match self {
            Self::Variable(v) => serde_json::to_value(v).map_err(|_| "Invalid variable"),
            Self::Literal(Value::List(v)) => v.iter().map(convert).collect(),
            Self::Literal(Value::Object(v)) => v
                .iter()
                .map(|(k, v)| Ok((k.clone(), convert(v)?)))
                .collect(),
            Self::Literal(v) => {
                serde_json::to_value(Variable::from(*v)).map_err(|_| "Invalid literal")
            }
        }
    }
}

/// Rewrites an identity value into the form GraphQL would coerce it to.
///
/// GraphQL accepts integer literals for `ID`, a single value where a list is
/// expected, and omitted input fields that have defaults. Each of these must
/// address the same bucket as the equivalent value sent as a variable, at
/// any depth of an input object.
fn normalize(value: &mut Json, ty: &Type, policy: &Policy) {
    if value.is_null() {
        return;
    }
    match nullable(ty) {
        Type::NamedType(t) if t == "ID" && value.is_number() => {
            *value = Json::String(value.to_string())
        }
        Type::NamedType(t) if t == "Float" && value.is_number() => {
            *value = Json::from(value.as_f64())
        }
        Type::NamedType(t) => {
            if let (Some(defs), Some(object)) = (policy.input(t), value.as_object_mut()) {
                let mut fields = serde_json::Map::new();
                for def in defs {
                    let mut field = object
                        .remove(&def.name)
                        .or_else(|| def.default.clone())
                        .unwrap_or_default();
                    normalize(&mut field, &def.ty, policy);
                    fields.insert(def.name.clone(), field);
                }
                *object = fields;
            }
        }
        Type::ListType(inner) => {
            if !value.is_array() {
                *value = Json::Array(vec![value.take()]);
            }
            for item in value.as_array_mut().unwrap() {
                normalize(item, inner, policy);
            }
        }
        Type::NonNullType(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_router::query_planner::utils::parsing::parse_schema;
    use serde_json::json;

    #[test]
    fn nested_input_objects_normalize_like_coerced_variables() {
        let policy = Policy::compile(
            &parse_schema(
                r#"
            input Filter { ids: [ID!], score: Float, inner: Inner = { id: 7 } }
            input Inner { id: ID, tag: String = "x" }
            type Query { find(filter: Filter): Int @rateLimit(identityArgs: ["filter"]) }
        "#,
            ),
            &Default::default(),
        )
        .unwrap();
        let ty = &policy.field("Query", "find").unwrap().rules[0].identities[0][0].ty;
        let mut literal = json!({ "ids": 1, "score": 2 });
        normalize(&mut literal, ty, &policy);
        let mut variable = json!({
            "ids": ["1"],
            "score": 2.0,
            "inner": { "id": "7", "tag": "x" },
        });
        normalize(&mut variable, ty, &policy);
        assert_eq!(literal, variable);
        assert_eq!(literal["inner"]["id"], "7");

        let mut absent = json!({});
        let mut null = json!({ "ids": null, "score": null });
        normalize(&mut absent, ty, &policy);
        normalize(&mut null, ty, &policy);
        assert_eq!(absent, null);
    }

    #[test]
    fn refunds_only_selections_without_errors_near_their_path() {
        use hive_router::executor::response::graphql_error::GraphQLErrorPath;
        use std::time::Duration;
        let item = |key: u8, selections: &[(&[&str], u64)]| {
            let selections = selections
                .iter()
                .map(|(path, cost)| SelectionCost {
                    path: path.iter().map(|s| s.to_string()).collect(),
                    cost: *cost,
                })
                .collect();
            let refund = Refund {
                key: [key; 32],
                cost: 0,
                window: Duration::from_secs(1),
            };
            (refund, selections)
        };
        let pending = || PendingRefunds {
            items: vec![
                item(1, &[(&["a"], 1), (&["b"], 2)]),
                item(2, &[(&["list", "c"], 4)]),
                item(3, &[(&["d"], 8)]),
            ],
        };
        let error = |path: Option<Vec<GraphQLErrorPathSegment>>| {
            let mut e = GraphQLError::from_message_and_code("boom", "X");
            e.path = path.map(|segments| GraphQLErrorPath { segments });
            e
        };
        let s = |s: &str| GraphQLErrorPathSegment::String(s.into());
        let costs = |refunds: Vec<Refund>| {
            refunds
                .iter()
                .map(|r| (r.key[0], r.cost))
                .collect::<Vec<_>>()
        };
        assert_eq!(costs(pending().into_refunds(&[])), [(1, 3), (2, 4), (3, 8)]);
        // Below `a`, and inside list item 2 under `list.c`.
        let errors = [
            error(Some(vec![s("a"), s("x")])),
            error(Some(vec![
                s("list"),
                GraphQLErrorPathSegment::Index(2),
                s("c"),
            ])),
        ];
        assert_eq!(costs(pending().into_refunds(&errors)), [(1, 2), (3, 8)]);
        // A failed parent fails its children.
        assert_eq!(
            costs(pending().into_refunds(&[error(Some(vec![s("list")]))])),
            [(1, 3), (3, 8)]
        );
        assert!(pending().into_refunds(&[error(None)]).is_empty());
    }
}
