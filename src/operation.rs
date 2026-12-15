use std::collections::HashMap;

use hive_router::{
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
    schema::{Path, Policy, Rule, nullable},
    store::{Charge, Key},
};

pub fn charges<'p>(
    policy: &'p Policy,
    request: &Request<'_>,
    caller: Key,
) -> Result<Vec<Charge<'p>>, &'static str> {
    let (kind, selections) = request.filtered_operation_for_plan.parts();
    let mut batch = Batch {
        charges: vec![],
        positions: HashMap::new(),
        caller,
    };
    batch.collect(policy, request, policy.root(kind), selections)?;
    Ok(batch.charges)
}

struct Batch<'p> {
    charges: Vec<Charge<'p>>,
    positions: HashMap<Key, usize>,
    caller: Key,
}

impl<'p> Batch<'p> {
    fn collect(
        &mut self,
        policy: &'p Policy,
        req: &Request<'_>,
        parent: &str,
        selections: &SelectionSet,
    ) -> Result<(), &'static str> {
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
                    for rule in &field.rules {
                        self.add(rule, f, req)?;
                    }
                    self.collect(policy, req, &field.output, &f.selections)?;
                }
                SelectionItem::InlineFragment(f) if included(&f.skip_if, &f.include_if) => {
                    self.collect(policy, req, &f.type_condition, &f.selections)?;
                }
                SelectionItem::InlineFragment(_) => {}
                SelectionItem::FragmentSpread(_) => {
                    return Err("Unexpanded fragment in normalized operation");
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
    ) -> Result<(), &'static str> {
        let mut hash = Sha256::new();
        hash.update(self.caller);
        hash.update(rule.window.as_millis().to_be_bytes());
        hash.update(rule.coordinate.as_bytes());
        for path in &rule.identities {
            let mut value = resolve(path, field, req)
                .map(|v| v.json(req))
                .transpose()?
                .unwrap_or(Json::Null);
            normalize(&mut value, &path.last().unwrap().ty);
            value.sort_all_objects();
            hash.update([0]);
            hash.update(serde_json::to_vec(&value).map_err(|_| "Invalid identity argument")?);
        }
        let key = hash.finalize().into();
        let cost = rule
            .weight
            .as_ref()
            .and_then(|path| resolve(path, field, req))
            .map_or(1, |value| value.weight().max(1) as u64);
        if let Some(&pos) = self.positions.get(&key) {
            self.charges[pos].cost = self.charges[pos].cost.saturating_add(cost);
        } else {
            self.positions.insert(key, self.charges.len());
            self.charges.push(Charge { key, rule, cost });
        }
        Ok(())
    }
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

// GraphQL accepts integer ID literals and singleton list inputs. They must
// address the same bucket as their coerced variable equivalents.
fn normalize(value: &mut Json, ty: &Type) {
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
        Type::ListType(inner) => {
            if !value.is_array() {
                *value = Json::Array(vec![value.take()]);
            }
            for item in value.as_array_mut().unwrap() {
                normalize(item, inner);
            }
        }
        _ => {}
    }
}
