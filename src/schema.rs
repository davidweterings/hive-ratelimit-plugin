//! Compiles `@rateLimit` directives and YAML rules into a [`Policy`].
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;

use hive_router::{
    graphql_tools::static_graphql::query as ast,
    graphql_tools::static_graphql::schema::{
        Definition, Directive, Document, Field, InputValue, Type, TypeDefinition, Value,
    },
    query_planner::state::supergraph_state::OperationKind,
};

/// The rules of one supergraph, ready to check operations against.
///
/// Compiled once per schema load. A field selected through an interface
/// carries the rules of every type that can implement it.
pub struct Policy {
    /// The query, mutation and subscription root type names.
    roots: [String; 3],
    /// Rules and output types by parent type name, then field name.
    fields: HashMap<String, HashMap<String, FieldPolicy>>,
    /// Input object definitions, used to normalize identity arguments.
    inputs: HashMap<String, Vec<InputField>>,
    /// Names of all limited fields, for the deduplication pre-check.
    protected_names: HashSet<String>,
    /// The `global` rule, which charges every operation once.
    pub global: Option<Arc<Rule>>,
    /// The number of limited fields, from directives and YAML.
    pub rule_count: usize,
}

/// One rule as written in Router YAML, or as read from a directive.
///
/// YAML uses snake case names. The directive uses the same names in camel
/// case. Every entry in `rules` needs a `field`. The `global` rule has none.
#[derive(Deserialize, Clone, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub field: Option<String>,
    pub max: Option<i64>,
    pub window: Option<String>,
    pub message: Option<String>,
    pub identity_args: Option<Vec<String>>,
    pub array_length_field: Option<String>,
    pub charge: Option<ChargeMode>,
}

/// Which admitted selections keep their charge.
#[derive(Deserialize, Clone, Copy, Default, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ChargeMode {
    /// Every admitted selection counts.
    #[default]
    Always,
    /// Only selections that fail count. The charge is reserved before
    /// execution and given back if the selection succeeds. Use this to limit
    /// failed attempts, such as wrong passwords.
    Errors,
}

/// The rules from Router YAML. They apply to every supergraph that loads.
#[derive(Default)]
pub struct Settings {
    pub rules: Vec<RuleConfig>,
    pub global: Option<RuleConfig>,
}

impl Settings {
    /// Checks everything that doesn't need a schema, so that mistakes fail at
    /// startup instead of at the first schema load.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(global) = &self.global {
            if global.field.is_some() {
                return Err(
                    "The global rate limit applies to whole operations and has no field".into(),
                );
            }
            Rule::build("*", global, None, &Inputs::new())
                .map_err(|why| format!("Invalid global rate limit: {why}"))?;
        }
        let mut seen = HashSet::new();
        for rule in &self.rules {
            let field = rule
                .field
                .as_deref()
                .ok_or("Every rate limit rule needs a field")?;
            if !seen.insert(field) {
                return Err(format!("Duplicate rate limit rule for {field}"));
            }
        }
        Ok(())
    }
}

/// What the policy knows about one field of an object or interface type.
#[derive(Default)]
pub struct FieldPolicy {
    /// The name of the field's type, without list or non-null wrappers.
    pub output_type: String,
    /// The field's own rule first, if any, then the rules it shares with
    /// related interface and object types.
    pub rules: Vec<Arc<Rule>>,
}

/// A validated rate limit for one field, or the global limit.
#[derive(Debug)]
pub struct Rule {
    /// `Type.field`, or `*` for the global rule.
    pub coordinate: String,
    /// Units allowed per window, from 1 to `i32::MAX`.
    pub max: u64,
    /// The sliding window, a whole number of milliseconds.
    pub window: Duration,
    /// The error message for a rejected operation.
    pub message: String,
    /// The `identityArgs` paths. Their values split the field's quota into
    /// separate buckets.
    pub identities: Vec<Path>,
    /// The `arrayLengthField` path. Each item in the list costs one unit.
    pub weight: Option<Path>,
    pub charge: ChargeMode,
}

impl Rule {
    /// Whether this is the `global` rule, which has no field.
    pub fn is_global(&self) -> bool {
        self.coordinate == "*"
    }
}

/// A path from a field argument into nested input objects, such as
/// `input.userId`. Checked against the schema when the rule is compiled.
pub type Path = Vec<PathSegment>;

/// One step of a [`Path`].
#[derive(Debug)]
pub struct PathSegment {
    /// The argument or input field name.
    pub name: String,
    /// The schema default, used when the request omits the value.
    pub default: Option<hive_router::query_planner::ast::value::Value>,
    /// The declared type.
    pub ty: Type,
}

/// An input object field. Used to normalize whole input objects that serve
/// as identity values.
pub struct InputField {
    pub name: String,
    pub ty: Type,
    pub default: Option<serde_json::Value>,
}

/// An object or interface type definition, borrowed from the schema.
struct TypeDef<'a> {
    name: &'a String,
    fields: &'a [Field],
    interfaces: &'a Vec<String>,
    is_object: bool,
}

/// Input object fields by input type name.
type Inputs<'a> = HashMap<&'a str, &'a [InputValue]>;

impl Policy {
    /// Compiles the directives in a supergraph and the YAML rules into a
    /// policy. Returns a readable error that names the field at fault.
    pub fn compile(doc: &Document, settings: &Settings) -> Result<Self, String> {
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
                Definition::TypeDefinition(TypeDefinition::Object(t)) => types.push(TypeDef {
                    name: &t.name,
                    fields: &t.fields,
                    interfaces: &t.implements_interfaces,
                    is_object: true,
                }),
                Definition::TypeDefinition(TypeDefinition::Interface(t)) => types.push(TypeDef {
                    name: &t.name,
                    fields: &t.fields,
                    interfaces: &t.implements_interfaces,
                    is_object: false,
                }),
                _ => {}
            }
        }

        let mut fields = HashMap::new();
        let mut protected_names = HashSet::new();
        let mut rule_count = 0;
        for t in &types {
            let name = t.name;
            let mut by_name = HashMap::new();
            for field in t.fields {
                let mut policy = FieldPolicy {
                    output_type: named_type(&field.field_type).to_owned(),
                    ..Default::default()
                };
                for d in field.directives.iter().filter(|d| d.name == "rateLimit") {
                    let coord = format!("{name}.{}", field.name);
                    if !policy.rules.is_empty() {
                        return Err(format!("Duplicate @rateLimit on {coord}"));
                    }
                    let rule = RuleConfig::from_directive(d, &defaults)
                        .and_then(|config| Rule::build(&coord, &config, Some(field), &inputs))
                        .map_err(|why| format!("Invalid @rateLimit on {coord}: {why}"))?;
                    policy.rules.push(Arc::new(rule));
                    protected_names.insert(field.name.clone());
                    rule_count += 1;
                }
                by_name.insert(field.name.clone(), policy);
            }
            fields.insert(name.clone(), by_name);
        }

        // A YAML rule replaces the directive on the same field, so operators
        // can tune limits without recomposing subgraphs.
        for config in &settings.rules {
            let coord = config.field.as_deref().unwrap_or_default();
            let unknown = || format!("Rate limit rule for unknown field {coord}");
            let (parent, name) = coord.split_once('.').ok_or_else(unknown)?;
            let field = types
                .iter()
                .find(|t| t.name == parent)
                .and_then(|t| t.fields.iter().find(|f| f.name == name))
                .ok_or_else(unknown)?;
            let rule = Rule::build(coord, config, Some(field), &inputs)
                .map_err(|why| format!("Invalid rate limit rule for {coord}: {why}"))?;
            let policy = fields.get_mut(parent).unwrap().get_mut(name).unwrap();
            if policy.rules.is_empty() {
                rule_count += 1;
            }
            policy.rules = vec![Arc::new(rule)];
            protected_names.insert(name.to_owned());
        }
        let global = settings
            .global
            .as_ref()
            .map(|config| Rule::build("*", config, None, &inputs).map(Arc::new))
            .transpose()?;

        // Before execution, a selection on an interface can resolve to any
        // type that implements it, directly or through another interface.
        // Give each field the rules of all its interfaces. Then give each
        // interface field the rules of every object type that implements it.
        let implements: HashMap<&str, &[String]> = types
            .iter()
            .map(|t| (t.name.as_str(), t.interfaces.as_slice()))
            .collect();
        let ancestors = |start: &str| {
            let mut seen = Vec::<&str>::new();
            let mut stack = vec![start];
            while let Some(name) = stack.pop() {
                for parent in implements.get(name).copied().unwrap_or_default() {
                    if parent != start && !seen.contains(&parent.as_str()) {
                        seen.push(parent);
                        stack.push(parent);
                    }
                }
            }
            seen
        };
        let own = |t: &str, f: &str| {
            fields
                .get(t)
                .and_then(|m: &HashMap<String, FieldPolicy>| m.get(f))
                .and_then(|p| p.rules.first().cloned())
        };
        let mut links = Vec::new();
        for t in &types {
            let supers = ancestors(t.name);
            for field in t.fields {
                let rules: Vec<_> = std::iter::once(t.name.as_str())
                    .chain(supers.iter().copied())
                    .filter_map(|i| own(i, &field.name))
                    .collect();
                for rule in &rules {
                    links.push((t.name.as_str(), &field.name, rule.clone()));
                }
                if t.is_object {
                    for &i in &supers {
                        if fields.get(i).is_some_and(|m| m.contains_key(&field.name)) {
                            for rule in &rules {
                                links.push((i, &field.name, rule.clone()));
                            }
                        }
                    }
                }
            }
        }
        for (name, field, rule) in links {
            let rules = &mut fields.get_mut(name).unwrap().get_mut(field).unwrap().rules;
            if !rules.iter().any(|r| Arc::ptr_eq(r, &rule)) {
                rules.push(rule);
            }
        }
        let inputs = inputs
            .into_iter()
            .map(|(name, defs)| {
                let defs = defs
                    .iter()
                    .map(|f| InputField {
                        name: f.name.clone(),
                        ty: f.value_type.clone(),
                        default: f.default_value.as_ref().and_then(constant_to_json),
                    })
                    .collect();
                (name.to_owned(), defs)
            })
            .collect();
        Ok(Self {
            roots,
            fields,
            inputs,
            protected_names,
            global,
            rule_count,
        })
    }

    /// The root type name for an operation kind.
    pub fn root(&self, kind: &OperationKind) -> &str {
        &self.roots[match kind {
            OperationKind::Query => 0,
            OperationKind::Mutation => 1,
            OperationKind::Subscription => 2,
        }]
    }

    /// The policy for a field, or `None` if the type has no such field.
    pub fn field(&self, parent: &str, name: &str) -> Option<&FieldPolicy> {
        self.fields.get(parent)?.get(name)
    }

    /// The fields of an input object type.
    pub fn input(&self, name: &str) -> Option<&[InputField]> {
        self.inputs.get(name).map(Vec::as_slice)
    }

    /// Whether any operation can be charged under this policy.
    pub fn has_limits(&self) -> bool {
        self.rule_count > 0 || self.global.is_some()
    }

    /// A quick check for inbound deduplication, run before the document is
    /// validated. Returns `true` if a global rule is set, or if any field in
    /// any operation or fragment has the name of a limited field. It can
    /// return `true` for a document that needs no charge, but never `false`
    /// for one that does.
    pub fn may_limit(&self, doc: &ast::Document) -> bool {
        use ast::{Definition, OperationDefinition as Op, Selection};
        if self.global.is_some() {
            return true;
        }
        // Visit each definition once, including named fragments, so spreads
        // need not be followed. Use a stack instead of recursion, since the
        // document is not validated yet and may be deeply nested.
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

impl RuleConfig {
    /// Reads the arguments of a `@rateLimit` directive, filling in defaults
    /// from the directive definition.
    fn from_directive(
        directive: &Directive,
        defaults: &HashMap<&str, &Value>,
    ) -> Result<Self, String> {
        let mut args = defaults.clone();
        args.extend(directive.arguments.iter().map(|(k, v)| (k.as_str(), v)));
        let mut config = Self::default();
        for (key, value) in args {
            match (key, value) {
                ("max", Value::Int(n)) => {
                    config.max = Some(n.as_i64().ok_or("max must be a positive GraphQL Int")?)
                }
                ("window", Value::String(s)) => config.window = Some(s.clone()),
                ("message", Value::String(s)) => config.message = Some(s.clone()),
                ("identityArgs", Value::List(paths)) => {
                    let paths = paths.iter().map(|path| match path {
                        Value::String(s) => Ok(s.clone()),
                        _ => Err("identityArgs must contain strings"),
                    });
                    config.identity_args = Some(paths.collect::<Result<_, _>>()?);
                }
                ("identityArgs", Value::String(s)) => config.identity_args = Some(vec![s.clone()]),
                ("arrayLengthField", Value::String(s)) => {
                    config.array_length_field = Some(s.clone())
                }
                ("charge", Value::String(s) | Value::Enum(s)) => {
                    config.charge = Some(match s.to_ascii_lowercase().as_str() {
                        "always" => ChargeMode::Always,
                        "errors" => ChargeMode::Errors,
                        _ => return Err("charge must be \"always\" or \"errors\"".into()),
                    })
                }
                _ => return Err(format!("unknown argument or invalid value for {key}")),
            }
        }
        Ok(config)
    }
}

impl Rule {
    /// Validates a rule and applies the defaults: a `max` of 5 and a window
    /// of one minute. `field` is the schema field the rule limits, and is
    /// `None` for the global rule.
    fn build(
        coord: &str,
        config: &RuleConfig,
        field: Option<&Field>,
        inputs: &Inputs,
    ) -> Result<Self, String> {
        let max = match config.max {
            None => 5,
            Some(n) if (1..=i32::MAX as i64).contains(&n) => n as u64,
            Some(_) => return Err("max must be a positive GraphQL Int".into()),
        };
        let window = match &config.window {
            None => Duration::from_secs(60),
            Some(s) => {
                let window = humantime::parse_duration(s).map_err(|e| format!("window: {e}"))?;
                if window.as_millis() == 0
                    || !window.subsec_nanos().is_multiple_of(1_000_000)
                    || window.as_millis() > (1u128 << 52)
                {
                    return Err(
                        "window must be a positive whole number of milliseconds within range"
                            .into(),
                    );
                }
                window
            }
        };
        let bind = |path: &str, list| match field {
            Some(field) => bind(path, field, inputs, list),
            None => Err("only field rules can read arguments".to_owned()),
        };
        let identities = config
            .identity_args
            .iter()
            .flatten()
            .map(|path| bind(path, false))
            .collect::<Result<_, _>>()?;
        let weight = config
            .array_length_field
            .as_deref()
            .map(|path| bind(path, true))
            .transpose()?;
        let message = config.message.clone().unwrap_or_else(|| match coord {
            "*" => "Rate limit exceeded".to_owned(),
            _ => format!("Rate limit exceeded for {coord}"),
        });
        Ok(Rule {
            coordinate: coord.to_owned(),
            max,
            window,
            message,
            identities,
            weight,
            charge: config.charge.unwrap_or_default(),
        })
    }
}

/// Resolves a dotted argument path, such as `input.userId`, against a
/// field's arguments. Every step but the last must be an input object. With
/// `expect_list`, the last step must be a list.
fn bind(path: &str, field: &Field, inputs: &Inputs, expect_list: bool) -> Result<Path, String> {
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
                .get(named_type(&arg.value_type))
                .ok_or_else(|| format!("expected input object in '{path}'"))?;
        } else if expect_list && !is_list {
            return Err(format!("arrayLengthField '{path}' must be a list"));
        }
        parts.push(PathSegment {
            name: name.into(),
            default: arg.default_value.as_ref().map(Into::into),
            ty: arg.value_type.clone(),
        });
    }
    Ok(parts)
}

/// Converts a schema default to JSON. Defaults are constants, so no request
/// variables are needed.
fn constant_to_json(value: &Value) -> Option<serde_json::Value> {
    let value: hive_router::query_planner::ast::value::Value = value.into();
    serde_json::to_value(hive_router::sonic_rs::Value::from(&value)).ok()
}

/// The type without its outer non-null marker.
pub fn nullable(ty: &Type) -> &Type {
    match ty {
        Type::NonNullType(inner) => inner,
        _ => ty,
    }
}

/// The underlying type name, without list or non-null wrappers.
fn named_type(ty: &Type) -> &str {
    match ty {
        Type::NamedType(name) => name,
        Type::ListType(inner) | Type::NonNullType(inner) => named_type(inner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_router::query_planner::utils::parsing::parse_schema;

    fn compile(doc: &Document) -> Result<Policy, String> {
        Policy::compile(doc, &Settings::default())
    }

    #[test]
    fn reads_composed_example_and_defaults() {
        let p = compile(&parse_schema(include_str!(
            "../examples/supergraph.graphql"
        )))
        .unwrap();
        assert_eq!(p.rule_count, 6);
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
        let p = compile(&parse_schema(include_str!(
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
        let p = compile(&parse_schema(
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
    fn rules_apply_through_every_interface_a_type_can_be_reached_by() {
        let p = compile(&parse_schema(
            r#"
            interface Root { x: Int @rateLimit(max: 1) }
            interface A implements Root { x: Int }
            interface B { x: Int y: Int }
            type T implements Root & A & B { x: Int y: Int @rateLimit(max: 2) }
            type U implements B { x: Int y: Int }
        "#,
        ))
        .unwrap();
        let root = p.field("Root", "x").unwrap().rules[0].clone();
        let y = p.field("T", "y").unwrap().rules[0].clone();
        let has = |t, f, rule: &Arc<Rule>| {
            p.field(t, f)
                .unwrap()
                .rules
                .iter()
                .any(|r| Arc::ptr_eq(r, rule))
        };
        // B is a sibling of Root, but querying x through B can still reach T.
        for t in ["Root", "A", "B", "T"] {
            assert!(has(t, "x", &root), "{t}.x");
        }
        assert!(has("B", "y", &y));
        assert!(!has("U", "x", &root) && !has("U", "y", &y));
        assert_eq!(p.field("B", "x").unwrap().rules.len(), 1);
        assert_eq!(p.rule_count, 2);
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
            "charge: \"sometimes\"",
        ] {
            let sdl =
                format!("type Query {{ test(id: ID, ids: [ID]): String @rateLimit({args}) }}");
            let err = compile(&parse_schema(&sdl)).err().unwrap();
            assert!(err.contains("Query.test"), "{args}: {err}");
        }
    }

    #[test]
    fn yaml_rules_override_directives_and_global_applies_to_every_operation() {
        let doc = parse_schema(
            r#"
            type Query { a(id: ID): Int @rateLimit(max: 9) b: Int c: Int }
        "#,
        );
        let rule = |field: &str, max| RuleConfig {
            field: Some(field.into()),
            max: Some(max),
            ..Default::default()
        };
        let settings = Settings {
            rules: vec![
                RuleConfig {
                    identity_args: Some(vec!["id".into()]),
                    charge: Some(ChargeMode::Errors),
                    ..rule("Query.a", 2)
                },
                rule("Query.b", 3),
            ],
            global: Some(RuleConfig {
                max: Some(100),
                ..Default::default()
            }),
        };
        settings.validate().unwrap();
        let p = Policy::compile(&doc, &settings).unwrap();
        let a = &p.field("Query", "a").unwrap().rules;
        assert_eq!((a.len(), a[0].max, a[0].charge), (1, 2, ChargeMode::Errors));
        assert_eq!(a[0].identities.len(), 1);
        assert_eq!(p.field("Query", "b").unwrap().rules[0].max, 3);
        assert!(p.field("Query", "c").unwrap().rules.is_empty());
        assert_eq!(p.rule_count, 2);
        assert!(p.global.as_ref().unwrap().is_global());
        assert!(p.may_limit(&hive_router::query_planner::utils::parsing::parse_operation("{c}")));

        let unknown = Settings {
            rules: vec![rule("Query.missing", 1)],
            ..Default::default()
        };
        let err = Policy::compile(&doc, &unknown).err().unwrap();
        assert!(err.contains("unknown field Query.missing"), "{err}");
        for bad in [
            Settings {
                rules: vec![rule("Query.b", 1), rule("Query.b", 2)],
                ..Default::default()
            },
            Settings {
                global: Some(RuleConfig {
                    identity_args: Some(vec!["id".into()]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Settings {
                global: Some(rule("Query.a", 1)),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err());
        }
    }
}
