//! Intermediate representation shared by the x86 lifter and source emitters.

/// Binary operators in simplified expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    /// Addition.
    Add,
    /// Subtraction.
    Sub,
    /// Multiplication.
    Mul,
    /// Division.
    Div,
    /// Bitwise AND.
    And,
    /// Bitwise OR.
    Or,
    /// Bitwise XOR.
    Xor,
    /// Shift left.
    Shl,
    /// Logical (unsigned) shift right.
    Shr,
    /// Arithmetic (signed) shift right.
    Sar,
}

impl BinOp {
    /// Operator token used by source emitters.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::And => "&",
            Self::Or => "|",
            Self::Xor => "^",
            Self::Shl => "<<",
            Self::Shr | Self::Sar => ">>",
        }
    }
}

/// Unary operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    /// Arithmetic negation.
    Neg,
    /// Bitwise complement.
    BitNot,
    /// Logical negation.
    Not,
}

/// Comparison operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    /// `==`
    Eq,
    /// `!=`
    Ne,
    /// Signed `<`
    Lt,
    /// Signed `<=`
    Le,
    /// Signed `>`
    Gt,
    /// Signed `>=`
    Ge,
    /// Unsigned `<`
    Ult,
    /// Unsigned `<=`
    Ule,
    /// Unsigned `>`
    Ugt,
    /// Unsigned `>=`
    Uge,
}

impl CmpOp {
    /// C-like operator token.
    #[must_use]
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt | Self::Ult => "<",
            Self::Le | Self::Ule => "<=",
            Self::Gt | Self::Ugt => ">",
            Self::Ge | Self::Uge => ">=",
        }
    }
}

/// A simplified expression in the recovered source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// Integer constant.
    Const(i64),
    /// Floating-point constant stored as IEEE-754 double bits.
    Float(u64),
    /// Named variable, register, or local (`var_4`, `rax`, `result`).
    Ident(String),
    /// Function argument by index, rendered with language-specific names.
    Arg(u32),
    /// String literal contents (without quotes).
    Str(String),
    /// Address of a global, or a raw address when no symbol is known.
    Addr {
        /// Numeric address.
        address: u64,
        /// Symbol name at the address, if known.
        name: Option<String>,
    },
    /// Binary operation.
    Bin {
        /// Operator.
        op: BinOp,
        /// Left operand.
        lhs: Box<Expr>,
        /// Right operand.
        rhs: Box<Expr>,
    },
    /// Unary operation.
    Unary {
        /// Operator.
        op: UnOp,
        /// Operand.
        expr: Box<Expr>,
    },
    /// Memory load through a pointer expression.
    Deref(Box<Expr>),
    /// Address-of an lvalue expression.
    AddrOf(Box<Expr>),
    /// Function call used as a value.
    Call {
        /// Callee name.
        name: String,
        /// Argument expressions.
        args: Vec<Expr>,
    },
    /// Comparison (used as a branch condition).
    Cmp {
        /// Comparison operator.
        op: CmpOp,
        /// Left operand.
        lhs: Box<Expr>,
        /// Right operand.
        rhs: Box<Expr>,
    },
    /// Opaque value, rendered in a comment-like form.
    Unknown(String),
}

impl Expr {
    /// Integer constant expression.
    #[must_use]
    pub fn constant(value: i64) -> Self {
        Self::Const(value)
    }

    /// Identifier expression.
    #[must_use]
    pub fn ident(name: impl Into<String>) -> Self {
        Self::Ident(name.into())
    }

    /// Build a binary expression with constant folding and identity rules.
    #[must_use]
    pub fn binary(op: BinOp, lhs: Expr, rhs: Expr) -> Self {
        use BinOp::{Add, And, Div, Mul, Or, Sar, Shl, Shr, Sub, Xor};
        if let (Expr::Const(a), Expr::Const(b)) = (&lhs, &rhs) {
            let value = match op {
                Add => a.wrapping_add(*b),
                Sub => a.wrapping_sub(*b),
                Mul => a.wrapping_mul(*b),
                Div => {
                    if *b == 0 {
                        return Self::Const(0);
                    }
                    a.wrapping_div(*b)
                }
                And => a & b,
                Or => a | b,
                Xor => a ^ b,
                Shl => a.wrapping_shl((*b as u32) & 63),
                Shr => ((*a as u64).wrapping_shr((*b as u32) & 63)) as i64,
                Sar => *a >> ((*b as u32) & 63),
            };
            return Self::Const(value);
        }
        match op {
            Add | Sub => {
                if let Expr::Const(b) = &rhs {
                    let b = *b;
                    if b == 0 {
                        return lhs;
                    }
                    if b < 0 {
                        let flipped = if op == Add { Sub } else { Add };
                        return Self::binary(flipped, lhs, Expr::Const(b.wrapping_neg()));
                    }
                    if let Expr::Bin {
                        op: Add,
                        lhs: inner,
                        rhs: inner_rhs,
                    } = &lhs
                    {
                        if let Expr::Const(a) = **inner_rhs {
                            let folded = if op == Add {
                                a.wrapping_add(b)
                            } else {
                                a.wrapping_sub(b)
                            };
                            return Self::binary(Add, (**inner).clone(), Expr::Const(folded));
                        }
                    }
                } else if matches!(&lhs, Expr::Const(0)) && op == Add {
                    return rhs;
                }
            }
            Mul => {
                if matches!(&rhs, Expr::Const(1)) {
                    return lhs;
                }
                if matches!(&lhs, Expr::Const(1)) {
                    return rhs;
                }
                if matches!(&rhs, Expr::Const(0)) || matches!(&lhs, Expr::Const(0)) {
                    return Self::Const(0);
                }
            }
            Div => {
                if matches!(&rhs, Expr::Const(1)) {
                    return lhs;
                }
            }
            And => {
                if let Expr::Const(value) = rhs {
                    if value == 0 {
                        return Self::Const(0);
                    }
                    if value == -1 {
                        return lhs;
                    }
                } else if let Expr::Const(value) = lhs {
                    if value == 0 {
                        return Self::Const(0);
                    }
                    if value == -1 {
                        return rhs;
                    }
                }
            }
            Or => {
                if let Expr::Const(value) = rhs {
                    if value == 0 {
                        return lhs;
                    }
                    if value == -1 {
                        return Self::Const(-1);
                    }
                } else if let Expr::Const(value) = lhs {
                    if value == 0 {
                        return rhs;
                    }
                    if value == -1 {
                        return Self::Const(-1);
                    }
                }
            }
            Xor => {
                if let Expr::Const(value) = rhs {
                    if value == 0 {
                        return lhs;
                    }
                } else if let Expr::Const(value) = lhs {
                    if value == 0 {
                        return rhs;
                    }
                }
            }
            Shl | Shr | Sar => {
                if matches!(&rhs, Expr::Const(0)) {
                    return lhs;
                }
            }
        }
        Self::Bin {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }

    /// Build a unary expression, folding constants.
    #[must_use]
    pub fn unary(op: UnOp, expr: Expr) -> Self {
        if let Expr::Const(value) = &expr {
            return match op {
                UnOp::Neg => Expr::Const(value.wrapping_neg()),
                UnOp::BitNot => Expr::Const(!*value),
                UnOp::Not => Expr::Const(i64::from(*value == 0)),
            };
        }
        Self::Unary {
            op,
            expr: Box::new(expr),
        }
    }

    /// Memory load.
    #[must_use]
    pub fn deref(expr: Expr) -> Self {
        Self::Deref(Box::new(expr))
    }

    /// Address of an lvalue.
    #[must_use]
    pub fn addr_of(expr: Expr) -> Self {
        Self::AddrOf(Box::new(expr))
    }

    /// Function call.
    #[must_use]
    pub fn call(name: impl Into<String>, args: Vec<Expr>) -> Self {
        Self::Call {
            name: name.into(),
            args,
        }
    }

    /// Comparison expression.
    #[must_use]
    pub fn cmp(op: CmpOp, lhs: Expr, rhs: Expr) -> Self {
        Self::Cmp {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }

    /// Collect identifiers referenced by the expression.
    pub fn collect_idents(&self, out: &mut Vec<String>) {
        match self {
            Self::Ident(name) => out.push(name.clone()),
            Self::Bin { lhs, rhs, .. } | Self::Cmp { lhs, rhs, .. } => {
                lhs.collect_idents(out);
                rhs.collect_idents(out);
            }
            Self::Unary { expr, .. } | Self::Deref(expr) | Self::AddrOf(expr) => {
                expr.collect_idents(out);
            }
            Self::Call { args, .. } => {
                for arg in args {
                    arg.collect_idents(out);
                }
            }
            _ => {}
        }
    }

    /// Replace a named identifier recursively (used for parameter naming).
    #[must_use]
    pub fn map_idents(&self, map: &dyn Fn(&str) -> Option<String>) -> Self {
        match self {
            Self::Ident(name) => map(name).map_or_else(|| self.clone(), Expr::Ident),
            Self::Bin { op, lhs, rhs } => Self::Bin {
                op: *op,
                lhs: Box::new(lhs.map_idents(map)),
                rhs: Box::new(rhs.map_idents(map)),
            },
            Self::Cmp { op, lhs, rhs } => Self::Cmp {
                op: *op,
                lhs: Box::new(lhs.map_idents(map)),
                rhs: Box::new(rhs.map_idents(map)),
            },
            Self::Unary { op, expr } => Self::Unary {
                op: *op,
                expr: Box::new(expr.map_idents(map)),
            },
            Self::Deref(expr) => Self::Deref(Box::new(expr.map_idents(map))),
            Self::AddrOf(expr) => Self::AddrOf(Box::new(expr.map_idents(map))),
            Self::Call { name, args } => Self::Call {
                name: name.clone(),
                args: args.iter().map(|arg| arg.map_idents(map)).collect(),
            },
            _ => self.clone(),
        }
    }
}

/// One statement of a recovered function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stmt {
    /// Jump target label.
    Label(String),
    /// Assignment `dst = value;`.
    Assign {
        /// Destination variable or register.
        dst: String,
        /// Value assigned.
        value: Expr,
    },
    /// Memory store `*address = value;`.
    Store {
        /// Pointer expression for the destination address.
        address: Expr,
        /// Value stored.
        value: Expr,
    },
    /// Expression evaluated for side effects (a call).
    Eval(Expr),
    /// Conditional jump `if cond goto target;`.
    IfGoto {
        /// Branch condition.
        cond: Expr,
        /// Target label.
        target: String,
    },
    /// Unconditional jump.
    Goto(String),
    /// Return from the function.
    Return(Option<Expr>),
    /// Informational comment emitted into the source.
    Comment(String),
}

/// Role of a recovered function, used to choose what to emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionClass {
    /// Program entry point (typically `main`).
    Entry,
    /// Application function from the binary's own code.
    User,
    /// Compiler/runtime/standard-library boilerplate.
    Runtime,
}

/// A recovered function ready for source emission.
#[derive(Debug, Clone)]
pub struct Function {
    /// Virtual address.
    pub address: u64,
    /// Byte size of the recovered range.
    pub size: u64,
    /// Display name (demangled when possible).
    pub name: String,
    /// Original symbol name, if any.
    pub raw_name: Option<String>,
    /// Function role.
    pub class: FunctionClass,
    /// Inferred parameter count.
    pub params: u32,
    /// Whether the function returns a value.
    pub returns_value: bool,
    /// Recovered body statements.
    pub statements: Vec<Stmt>,
    /// Number of machine instructions decoded.
    pub instruction_count: usize,
    /// Names of directly called functions/imports.
    pub call_targets: Vec<String>,
    /// String literals referenced by the function.
    pub string_refs: Vec<String>,
    /// Notes about approximations or unsupported constructs.
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_constants() {
        let sum = Expr::binary(BinOp::Add, Expr::constant(2), Expr::constant(40));
        assert_eq!(sum, Expr::constant(42));
        let shift = Expr::binary(BinOp::Shl, Expr::constant(1), Expr::constant(4));
        assert_eq!(shift, Expr::constant(16));
    }

    #[test]
    fn applies_identities() {
        let x = Expr::ident("rax");
        assert_eq!(Expr::binary(BinOp::Add, x.clone(), Expr::constant(0)), x);
        assert_eq!(Expr::binary(BinOp::Mul, x.clone(), Expr::constant(1)), x);
        assert_eq!(Expr::binary(BinOp::Mul, x.clone(), Expr::constant(0)), Expr::constant(0));
        let negative = Expr::binary(BinOp::Add, x.clone(), Expr::constant(-8));
        assert_eq!(
            negative,
            Expr::Bin {
                op: BinOp::Sub,
                lhs: Box::new(x),
                rhs: Box::new(Expr::constant(8)),
            }
        );
    }

    #[test]
    fn maps_identifiers() {
        let call = Expr::call("puts", vec![Expr::ident("var_8")]);
        let mapped = call.map_idents(&|name| (name == "var_8").then(|| "message".to_owned()));
        assert_eq!(mapped, Expr::call("puts", vec![Expr::ident("message")]));
    }
}
