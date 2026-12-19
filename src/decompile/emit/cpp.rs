//! C++ source emitter.
//!
//! Delegates to the shared C-like emitter with C++ includes and qualified-name
//! sanitization. Demangled `Namespace::function` names become valid free
//! functions (`Namespace__function`) while preserving the original display name
//! in comments and call sites.

use crate::binary::BinaryImage;
use crate::decompile::emit::c;
use crate::decompile::functions::Resolver;
use crate::decompile::ir::Function;
use crate::detect::CompilerInfo;

/// Emit a C++ source file.
#[must_use]
pub fn emit(
    image: &BinaryImage,
    functions: &[Function],
    resolver: &Resolver,
    compiler: Option<&CompilerInfo>,
) -> String {
    c::emit_like(image, functions, resolver, compiler, true)
}
