use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use hive_router::{
    graphql_tools::static_graphql::query as ast,
    graphql_tools::static_graphql::schema::{
        Definition, Directive, Document, Field, InputValue, Type, TypeDefinition, Value,
    },
    query_planner::state::supergraph_state::OperationKind,
};

pub struct Policy {
    roots: [String; 3],
    fields: HashMap<String, HashMap<String, FieldPolicy>>,
    protected_names: HashSet<String>,
    pub rule_count: usize,
}

#[derive(Default)]
pub struct FieldPolicy {
    pub output: String,
    pub rules: Vec<Arc<Rule>>,
}

#[derive(Debug)]
pub struct Rule {
    pub coordinate: String,
    pub max: u64,
    pub window: Duration,
    pub message: String,
    pub identities: Vec<Path>,
    pub weight: Option<Path>,
}

pub type Path = Vec<Part>;

#[derive(Debug)]
pub struct Part {
    pub name: String,
    pub default: Option<hive_router::query_planner::ast::value::Value>,
    pub ty: Type,
}

type Inputs<'a> = HashMap<&'a str, &'a [InputValue]>;

impl Policy {
    pub fn compile(doc: &Document) -> Result<Self, String> {
        let mut roots: [String; 3] = ["Query".into(), "Mutation".into(), "Subscription".into()];
        let mut inputs = Inputs::new();
        let mut types = Vec::new();
        let mut defaults = HashMap::new();
        for def in &doc.definitions {
            match def {
                Definition::SchemaDefinition(s) => {
                    for (root, name) in
                        roots
                            .iter_mut()
                            .zip([&s.query, &s.mutation, &s.subscription])
                    {
                        if let Some(name) = name {
                            root.clone_from(name);
                        }
                    }
                }
                Definition::DirectiveDefinition(d) if d.name == "rateLimit" => {
                    for arg in &d.arguments {
                        if let Some(value) = &arg.default_value {
                            defaults.insert(arg.name.as_str(), value);
                        }
                    }
                }
                Definition::TypeDefinition(TypeDefinition::InputObject(input)) => {
                    inputs.insert(&input.name, &input.fields);
                }
                Definition::TypeDefinition(TypeDefinition::Object(t)) => {
                    types.push((&t.name, &t.fields, &t.implements_interfaces));
                }
                Definition::TypeDefinition(TypeDefinition::Interface(t)) => {
                    types.push((&t.name, &t.fields, &t.implements_interfaces));
                }
                _ => {}
            }
        }

        let mut fields = HashMap::new();
        let mut protected_names = HashSet::new();
        let mut rule_count = 0;
        for &(name, defs, _) in &types {
            let mut by_name = HashMap::new();
            for field in defs {
                let mut policy = FieldPolicy {
                    output: named(&field.field_type).to_owned(),
                    ..Default::default()
                };
                for d in field.directives.iter().filter(|d| d.name == "rateLimit") {
                    let coord = format!("{name}.{}", field.name);
                    if !policy.rules.is_empty() {
                        return Err(format!("Duplicate @rateLimit on {coord}"));
                    }
                    let rule = Rule::parse(&coord, d, field, &inputs, &defaults)
                        .map_err(|why| format!("Invalid @rateLimit on {coord}: {why}"))?;
                    policy.rules.push(Arc::new(rule));
                    protected_names.insert(field.name.clone());
                    rule_count += 1;
                }
                by_name.insert(field.name.clone(), policy);
            }
            fields.insert(name.clone(), by_name);
        }

        // A field declared on an interface can also be requested on a concrete
        // type, and vice versa. Before execution we don't know the runtime type.
        let mut links = Vec::new();
        for (name, _, interfaces) in types {
            for interface in interfaces {
                if let Some(parent) = fields.get(interface) {
                    for (field, base) in parent {
                        if let Some(child) = fields[name].get(field) {
                            for (target, source) in [(name, base), (interface, child)] {
                                if let Some(rule) = source.rules.first() {
                                    links.push((target, field.clone(), rule.clone()));
                                }
                            }
                        }
                    }
                }
            }
        }
        for (name, field, rule) in links {
            fields
                .get_mut(name)
                .unwrap()
                .get_mut(&field)
                .unwrap()
                .rules
                .push(rule);
        }
        Ok(Self {
            roots,
            fields,
            protected_names,
            rule_count,
        })
    }

    pub fn root(&self, kind: &OperationKind) -> &str {
        &self.roots[match kind {
            OperationKind::Query => 0,
            OperationKind::Mutation => 1,
            OperationKind::Subscription => 2,
        }]
    }

    pub fn field(&self, parent: &str, name: &str) -> Option<&FieldPolicy> {
        self.fields.get(parent)?.get(name)
    }

    // Conservative pre-check only for inbound dedupe. Look at every
    // definition once (including named fragments), without following spreads
    // or recursing through an as-yet unvalidated document.
    pub fn may_limit(&self, doc: &ast::Document) -> bool {
        use ast::{Definition, OperationDefinition as Op, Selection};
        let mut pending = Vec::new();
        for definition in &doc.definitions {
            pending.push(match definition {
                Definition::Fragment(f) => &f.selection_set,
                Definition::Operation(op) => match op {
                    Op::SelectionSet(set) => set,
                    Op::Query(q) => &q.selection_set,
                    Op::Subscription(s) => &s.selection_set,
                    Op::Mutation(m) => &m.selection_set,
                },
            });
        }
        while let Some(set) = pending.pop() {
            for selection in &set.items {
                match selection {
                    Selection::Field(f) => {
                        if self.protected_names.contains(&f.name) {
                            return true;
                        }
                        if !f.selection_set.items.is_empty() {
                            pending.push(&f.selection_set);
                        }
                    }
                    Selection::InlineFragment(f) => pending.push(&f.selection_set),
                    Selection::FragmentSpread(_) => {}
                }
            }
        }
        false
    }
}

impl Rule {
    fn parse(
        coord: &str,
        directive: &Directive,
        field: &Field,
        inputs: &Inputs,
        defaults: &HashMap<&str, &Value>,
    ) -> Result<Self, String> {
        let mut args = defaults.clone();
        let mut seen = HashSet::new();
        for (key, value) in &directive.arguments {
            if !seen.insert(key) {
                return Err(format!("duplicate argument {key}"));
            }
            args.insert(key, value);
        }
        let mut rule = Rule {
            coordinate: coord.to_owned(),
            max: 5,
            window: Duration::from_secs(60),
            message: format!("Rate limit exceeded for {coord}"),
            identities: vec![],
            weight: None,
        };
        for (key, value) in args {
            match (key, value) {
                ("max", Value::Int(n)) => {
                    rule.max = n
                        .as_i64()
                        .filter(|n| (1..=i32::MAX as i64).contains(n))
                        .ok_or("max must be a positive GraphQL Int")?
                        as u64;
                }
                ("window", Value::String(s)) => {
                    rule.window =
                        humantime::parse_duration(s).map_err(|e| format!("window: {e}"))?;
                    if rule.window.as_millis() == 0
                        || !rule.window.subsec_nanos().is_multiple_of(1_000_000)
                        || rule.window.as_millis() > (1u128 << 52)
                    {
                        return Err(
                            "window must be a positive whole number of milliseconds within range"
                                .into(),
                        );
                    }
                }
                ("message", Value::String(s)) => rule.message.clone_from(s),
                ("identityArgs", Value::List(paths)) => {
                    for path in paths {
                        let Value::String(s) = path else {
                            return Err("identityArgs must contain strings".into());
                        };
                        rule.identities.push(bind(s, field, inputs, false)?);
                    }
                }
                ("identityArgs", Value::String(s)) => {
                    rule.identities.push(bind(s, field, inputs, false)?)
                }
                ("arrayLengthField", Value::String(s)) => {
                    rule.weight = Some(bind(s, field, inputs, true)?)
                }
                _ => return Err(format!("unknown argument or invalid value for {key}")),
            }
        }
        Ok(rule)
    }
}

fn bind(path: &str, field: &Field, inputs: &Inputs, list: bool) -> Result<Path, String> {
    let mut defs = field.arguments.as_slice();
    let mut parts = Vec::new();
    let mut segments = path.split('.').peekable();
    while let Some(name) = segments.next() {
        let arg = defs
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| format!("unknown argument path '{path}'"))?;
        let is_list = matches!(nullable(&arg.value_type), Type::ListType(_));
        if segments.peek().is_some() {
            if is_list {
                return Err(format!("cannot traverse list in '{path}'"));
            }
            defs = inputs
                .get(named(&arg.value_type))
                .ok_or_else(|| format!("expected input object in '{path}'"))?;
        } else if list && !is_list {
            return Err(format!("arrayLengthField '{path}' must be a list"));
        }
        parts.push(Part {
            name: name.into(),
            default: arg.default_value.as_ref().map(Into::into),
            ty: arg.value_type.clone(),
        });
    }
    Ok(parts)
}

pub fn nullable(ty: &Type) -> &Type {
    match ty {
        Type::NonNullType(inner) => inner,
        _ => ty,
    }
}

fn named(ty: &Type) -> &str {
    match ty {
        Type::NamedType(name) => name,
        Type::ListType(inner) | Type::NonNullType(inner) => named(inner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_router::query_planner::utils::parsing::parse_schema;

    #[test]
    fn reads_composed_example_and_defaults() {
        let p = Policy::compile(&parse_schema(include_str!(
            "../examples/supergraph.graphql"
        )))
        .unwrap();
        assert_eq!(p.rule_count, 5);
        let rule = &p.field("Query", "lookup").unwrap().rules[0];
        assert_eq!(rule.identities[0].len(), 2);
        assert!(rule.identities[0][1].default.is_some());
        assert_eq!(rule.window, Duration::from_secs(60));
        let rule = &p.field("Mutation", "submit").unwrap().rules[0];
        assert_eq!(rule.weight.as_ref().unwrap()[0].name, "items");
    }

    #[test]
    fn dedupe_precheck_considers_field_names_in_all_fragments_and_ignores_aliases() {
        use hive_router::query_planner::utils::parsing::parse_operation;
        let p = Policy::compile(&parse_schema(include_str!(
            "../examples/supergraph.graphql"
        )))
        .unwrap();
        assert!(!p.may_limit(&parse_operation("{search:ping}")));
        assert!(p.may_limit(&parse_operation(
            "{viewer{...F}} fragment F on Viewer {alias:email}"
        )));
        assert!(p.may_limit(&parse_operation("{viewer{... on Viewer {email}}}")));
    }

    #[test]
    fn respects_schema_roots_and_directive_defaults() {
        let p = Policy::compile(&parse_schema(
            r#"
            schema { query: Root }
            directive @rateLimit(max: Int = 7, window: String = "2h") on FIELD_DEFINITION
            type Root { a: Int @rateLimit b: Int @rateLimit(max: 3) }
        "#,
        ))
        .unwrap();
        assert_eq!(p.root(&OperationKind::Query), "Root");
        let rule = &p.field("Root", "a").unwrap().rules[0];
        assert_eq!(rule.max, 7);
        assert_eq!(rule.window, Duration::from_secs(7200));
        assert_eq!(p.field("Root", "b").unwrap().rules[0].max, 3);
    }

    #[test]
    fn interface_and_implementation_share_limits() {
        let p = Policy::compile(&parse_schema(
            r#"
            interface Node { id: ID! @rateLimit name: String }
            type Product implements Node { id: ID! name: String @rateLimit }
        "#,
        ))
        .unwrap();
        for field in ["id", "name"] {
            let rule = &p.field("Node", field).unwrap().rules[0];
            assert!(Arc::ptr_eq(
                rule,
                &p.field("Product", field).unwrap().rules[0]
            ));
            assert_eq!(rule.max, 5);
        }
    }

    #[test]
    fn rejects_invalid_rules_with_coordinate() {
        for args in [
            "max: 0",
            "max: -1",
            "max: 2.5",
            "window: \"0s\"",
            "window: \"1us\"",
            "window: \"nonsense\"",
            "arrayLengthField: \"id\"",
            "identityArgs: [\"absent\"]",
            "identityArgs: [\"id.foo\"]",
            "identityArgs: [\"ids.foo\"]",
            "unknown: true",
            "identityArgs: [null]",
        ] {
            let sdl =
                format!("type Query {{ test(id: ID, ids: [ID]): String @rateLimit({args}) }}");
            let err = Policy::compile(&parse_schema(&sdl)).err().unwrap();
            assert!(err.contains("Query.test"), "{args}: {err}");
        }
    }
}
