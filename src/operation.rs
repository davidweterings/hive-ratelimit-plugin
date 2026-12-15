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

pub enum Error {
    /// The operation addresses more distinct buckets than allowed.
    TooManyBuckets,
    Invalid(&'static str),
}

impl From<&'static str> for Error {
    fn from(reason: &'static str) -> Self {
        Self::Invalid(reason)
    }
}

/// The buckets an operation charges, aggregated by key.
pub struct Plan<'p> {
    pub charges: Vec<Charge<'p>>,
    /// For each charge of an `errors` rule, the response paths that make up
    /// its cost. Empty for rules that always charge.
    uses: Vec<Vec<Use>>,
}

struct Use {
    path: Vec<String>,
    cost: u64,
}

pub fn plan<'p>(
    policy: &'p Policy,
    request: &Request<'_>,
    caller: Key,
    max_buckets: usize,
) -> Result<Plan<'p>, Error> {
    let (kind, selections) = request.filtered_operation_for_plan.parts();
    let mut batch = Batch {
        plan: Plan {
            charges: vec![],
            uses: vec![],
        },
        positions: HashMap::new(),
        caller,
        max_buckets,
        policy,
        path: vec![],
    };
    batch.collect(request, policy.root(kind), selections)?;
    // The global rule counts operations, outside the per-operation bucket bound.
    if let Some(rule) = &policy.global {
        let key = bucket(caller, rule, []).map_err(Error::Invalid)?;
        batch.push(key, rule, 1);
    }
    Ok(batch.plan)
}

impl Plan<'_> {
    pub fn refundable(&self) -> bool {
        self.charges
            .iter()
            .any(|c| c.rule.charge == ChargeMode::Errors)
    }

    /// Owned refunds pending the execution result.
    pub fn pending(&self) -> Pending {
        let items = self
            .charges
            .iter()
            .zip(&self.uses)
            .filter(|(c, _)| c.rule.charge == ChargeMode::Errors)
            .map(|(c, uses)| {
                let uses = uses
                    .iter()
                    .map(|u| Use {
                        path: u.path.clone(),
                        cost: u.cost,
                    })
                    .collect();
                (
                    Refund {
                        key: c.key,
                        cost: 0,
                        window: c.rule.window,
                    },
                    uses,
                )
            })
            .collect();
        Pending { items }
    }
}

/// Charges of `errors` rules, waiting for the execution result.
pub struct Pending {
    items: Vec<(Refund, Vec<Use>)>,
}

impl Pending {
    /// Give back the cost of every selection that resolved without an error
    /// at, above or below its response path. An error without a path fails
    /// every selection.
    pub fn refunds(self, errors: &[GraphQLError]) -> Vec<Refund> {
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
            .filter_map(|(mut refund, uses)| {
                refund.cost = uses
                    .iter()
                    .filter(|u| {
                        !paths
                            .iter()
                            .any(|p| p.iter().zip(&u.path).all(|(a, b)| *a == b.as_str()))
                    })
                    .map(|u| u.cost)
                    .sum();
                (refund.cost > 0).then_some(refund)
            })
            .collect()
    }
}

struct Batch<'p> {
    plan: Plan<'p>,
    positions: HashMap<Key, usize>,
    caller: Key,
    max_buckets: usize,
    policy: &'p Policy,
    // Response keys from the root to the current selection.
    path: Vec<String>,
}

impl<'p> Batch<'p> {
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
                        self.add(rule, f, req)?;
                    }
                    self.collect(req, &field.output, &f.selections)?;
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

    fn add(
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
        let key = bucket(self.caller, rule, values)?;
        let cost = rule
            .weight
            .as_ref()
            .and_then(|path| resolve(path, field, req))
            .map_or(1, |value| value.weight().max(1) as u64);
        // Each distinct bucket costs storage and a key in the atomic check.
        // Bound the work one operation can create, before it reaches storage.
        if !self.positions.contains_key(&key) && self.plan.charges.len() == self.max_buckets {
            return Err(Error::TooManyBuckets);
        }
        let pos = self.push(key, rule, cost);
        if rule.charge == ChargeMode::Errors {
            self.plan.uses[pos].push(Use {
                path: self.path.clone(),
                cost,
            });
        }
        Ok(())
    }

    fn push(&mut self, key: Key, rule: &'p Rule, cost: u64) -> usize {
        if let Some(&pos) = self.positions.get(&key) {
            let charge = &mut self.plan.charges[pos];
            charge.cost = charge.cost.saturating_add(cost);
            return pos;
        }
        let pos = self.plan.charges.len();
        self.positions.insert(key, pos);
        self.plan.charges.push(Charge { key, rule, cost });
        self.plan.uses.push(vec![]);
        pos
    }
}

/// The bucket of a rule for a caller and normalized identity values.
pub fn bucket(
    caller: Key,
    rule: &Rule,
    values: impl IntoIterator<Item = Json>,
) -> Result<Key, &'static str> {
    let mut hash = Sha256::new();
    hash.update(caller);
    hash.update(rule.window.as_millis().to_be_bytes());
    hash.update(rule.coordinate.as_bytes());
    for mut value in values {
        value.sort_all_objects();
        hash.update([0]);
        hash.update(serde_json::to_vec(&value).map_err(|_| "Invalid identity argument")?);
    }
    Ok(hash.finalize().into())
}

// Read only the requested path. A bulk mutation can be charged by length
// without copying its input array or materializing its elements.
enum Input<'a> {
    Literal(&'a Value),
    Variable(&'a Variable),
}

fn input<'a>(value: &'a Value, req: &'a Request<'_>) -> Option<Input<'a>> {
    match value {
        Value::Variable(name) => req.coerced_variable(name).map(Input::Variable),
        value => Some(Input::Literal(value)),
    }
}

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
    fn weight(&self) -> usize {
        match self {
            Self::Literal(Value::List(list)) => list.len(),
            Self::Variable(v) => v.as_array().map_or(1, |a| a.len()),
            _ => 1,
        }
    }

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

// GraphQL accepts integer ID literals, singleton list inputs and omitted
// input fields with defaults. They must address the same bucket as their
// coerced variable equivalents, at any depth of an input object.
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
        let item = |key: u8, uses: &[(&[&str], u64)]| {
            let uses = uses
                .iter()
                .map(|(path, cost)| Use {
                    path: path.iter().map(|s| s.to_string()).collect(),
                    cost: *cost,
                })
                .collect();
            let refund = Refund {
                key: [key; 32],
                cost: 0,
                window: Duration::from_secs(1),
            };
            (refund, uses)
        };
        let pending = || Pending {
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
        assert_eq!(costs(pending().refunds(&[])), [(1, 3), (2, 4), (3, 8)]);
        // Below `a`, and inside list item 2 under `list.c`.
        let errors = [
            error(Some(vec![s("a"), s("x")])),
            error(Some(vec![
                s("list"),
                GraphQLErrorPathSegment::Index(2),
                s("c"),
            ])),
        ];
        assert_eq!(costs(pending().refunds(&errors)), [(1, 2), (3, 8)]);
        // A failed parent fails its children.
        assert_eq!(
            costs(pending().refunds(&[error(Some(vec![s("list")]))])),
            [(1, 3), (3, 8)]
        );
        assert!(pending().refunds(&[error(None)]).is_empty());
    }

    mod properties {
        use super::super::*;
        use hive_router::query_planner::utils::parsing::parse_schema;
        use proptest::prelude::*;

        fn json() -> impl Strategy<Value = Json> {
            let leaf = prop_oneof![
                Just(Json::Null),
                any::<bool>().prop_map(Json::from),
                any::<i32>().prop_map(Json::from),
                (-1e9f64..1e9).prop_map(Json::from),
                prop::sample::select(vec!["", "1", "a b", "7"]).prop_map(Json::from),
            ];
            leaf.prop_recursive(4, 32, 4, |inner| {
                let key = prop::sample::select(vec!["ids", "score", "inner", "id", "tag", "x"]);
                prop_oneof![
                    prop::collection::vec(inner.clone(), 0..4).prop_map(Json::Array),
                    prop::collection::btree_map(key.prop_map(String::from), inner, 0..5)
                        .prop_map(|m| Json::Object(m.into_iter().collect())),
                ]
            })
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2000))]
            // Normalizing twice changes nothing, so a literal and a variable
            // that normalize alike always share a bucket, whatever the input.
            #[test]
            fn normalize_is_total_and_idempotent(value in json(), ty in 0usize..6) {
                let policy = Policy::compile(
                    &parse_schema(
                        r#"
                        input Filter { ids: [ID!], score: Float, inner: Inner = { id: 7 } }
                        input Inner { id: ID, tag: String = "x" }
                        type Query {
                          a(id: ID, f: Float, ids: [ID], filter: Filter, filters: [Filter!], s: String): Int
                            @rateLimit(identityArgs: ["id", "f", "ids", "filter", "filters", "s"])
                        }
                    "#,
                    ),
                    &Default::default(),
                )
                .unwrap();
                let rule = &policy.field("Query", "a").unwrap().rules[0];
                let ty = &rule.identities[ty][0].ty;
                let mut once = value.clone();
                normalize(&mut once, ty, &policy);
                let mut twice = once.clone();
                normalize(&mut twice, ty, &policy);
                prop_assert_eq!(once, twice);
            }
        }
    }
}
