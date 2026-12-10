use super::*;


/// Result of parsing a (possibly nested) name.
pub(super) struct NameInfo {
    pub(super) text: String,
    pub(super) is_const: bool,
    pub(super) is_volatile: bool,
    pub(super) is_restrict: bool,
    /// `&` or `&&` ref-qualifier on a member function.
    pub(super) ref_qual: Option<&'static str>,
    /// True when the *last* component of the name is a template-id, i.e. the
    /// name denotes a function template (whose bare function type starts with
    /// the return type). A template-id in a mere prefix does NOT set this.
    pub(super) fn_is_template: bool,
    /// True when the whole name is exactly one substitution (`S_`, `St`, …).
    /// Such a name used as a type is not re-added to the substitution table.
    pub(super) is_bare_sub: bool,
}

impl NameInfo {
    pub(super) fn plain(text: String) -> Self {
        NameInfo {
            text,
            is_const: false,
            is_volatile: false,
            is_restrict: false,
            ref_qual: None,
            fn_is_template: false,
            is_bare_sub: false,
        }
    }
}

/// How an expression prints when used as an operand of another operator.
/// libiberty parenthesises literal and binary/ternary operands
/// (`(1)+(2)`, `!(1)`, `sizeof (1)`) but not names, calls or casts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ExprKind {
    /// Numeric / enum literal: parenthesised as an operand.
    Literal,
    /// Binary operator expression: parenthesised as an operand.
    Binary,
    /// Ternary `?:` expression: parenthesised as an operand.
    Ternary,
    /// Anything else (names, substitutions, template params, unary ops,
    /// address literals, casts, scope expressions, …): no parens.
    Other,
}

impl ExprKind {
    pub(super) fn needs_parens(self) -> bool {
        matches!(
            self,
            ExprKind::Literal | ExprKind::Binary | ExprKind::Ternary
        )
    }
}

/// Which wrapper to apply to a type string.
#[derive(Clone, Copy)]
pub(super) enum WrapKind {
    Ptr,
    LRef,
    RRef,
    Const,
}

/// A template-id's argument list and the range its first `J` pack
/// covers in the flattened list (for `Dp` pack expansion).
pub(super) type TplArgs = (Vec<String>, Option<(usize, usize)>);

pub(super) struct Parser<'a, 'b> {
    pub(super) buf: &'a [u8],
    pub(super) pos: usize,
    pub(super) subs: &'b mut Vec<String>,
    pub(super) depth: u8,
    /// Stack of template argument lists (demangled strings) for resolving
    /// template parameters (`T_`, `T0_`). Only the innermost enclosing
    /// template's list is consulted. Argument lists are pushed when a
    /// template-id is parsed in *name* context (function names); template-ids
    /// parsed as types do not change the scope, and while a template-id's own
    /// arguments are being parsed the new list is not yet in scope.
    pub(super) tpl_stack: Vec<TplArgs>,
    /// The most recently parsed source/template name (`di->last_name` in
    /// libiberty). A `D`/`C` (destructor/constructor) component of a nested
    /// name takes its name from this, NOT from the prefix's last component:
    /// after `A::B` and then `C`, `NS0_D1Ev` prints `A::B::~C`. Source names
    /// and template-ids (reset to the template name after the arguments)
    /// update it; operators and substitutions do not.
    pub(super) last_name: Option<String>,
    /// Base name for ctor/dtor components inside the innermost nested
    /// name being parsed (llvm-cxxfilt model): reset at nested-name
    /// entry, updated by source-name/substitution/template-id
    /// components, left unchanged by operators. Distinguishes the
    /// current nested name's prefix from names parsed in earlier
    /// sibling template arguments.
    pub(super) base_name: Option<String>,
    /// Argument lists currently being parsed (innermost last), for
    /// resolving `T_` references to sibling arguments parsed so far
    /// in the same list (SFINAE `enable_if<is_signed<T>>` patterns).
    pub(super) args_frames: Vec<Vec<String>>,
}

/// What kind of substitution was parsed. Only `St` is a *prefix* (a
/// following source name / operator joins it); the others are complete.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SubKind {
    /// `S_`, `S0_`, … — a numbered substitution, already in the table.
    Numbered,
    /// `St` — the `std::` prefix.
    StdPrefix,
    /// `Sb`, `Sa` — a standard-substitution template name.
    StdName,
    /// `Ss`, `Si`, `So`, `Sd` — a complete standard-substitution type.
    StdComplete,
}

