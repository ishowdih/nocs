//! x86 / x86-64 lifting into the decompiler IR.
//!
//! The lifter performs a linear symbolic evaluation of each recovered
//! function: registers hold symbolic expressions, memory locations become
//! named locals, direct calls become temporary assignments, and control flow
//! is lowered to `if (...) goto` / `goto` / `return`. It is deliberately
//! best-effort: unsupported instructions are skipped and noted rather than
//! failing the whole decompilation.

use std::collections::{HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::binary::{Architecture, BinaryFormat, BinaryImage, SectionInfo};
use crate::decompile::functions::{FunctionSpan, Resolver};
use crate::decompile::ir::{BinOp, CmpOp, Expr, Function, Stmt, UnOp};

/// A decoded memory operand, resolved to a readable location where possible.
enum MemRef {
    /// Stack-passed function argument.
    Arg(u32),
    /// Named local variable (`var_4`, `stack_0`).
    Local(String),
    /// Direct memory access at a known virtual address.
    Global {
        address: u64,
        name: Option<String>,
    },
    /// Memory access through a computed pointer.
    Address(Expr),
}

/// Destination of an instruction that writes a value.
enum Dst {
    Reg(Register),
    Local(String),
    Arg(u32),
    Address(Expr),
    Ignore,
}

struct Lifter<'a> {
    image: &'a BinaryImage,
    resolver: &'a Resolver,
    bitness: u32,
    env: HashMap<Register, Expr>,
    arg_regs: Vec<Register>,
    arg_written: Vec<bool>,
    push_stack: Vec<Expr>,
    stmts: Vec<Stmt>,
    call_targets: Vec<String>,
    string_refs: Vec<String>,
    notes: Vec<String>,
    /// Comparison operands plus whether they came from `test` and the operand width in bits.
    compare: Option<(Expr, Expr, bool, u32)>,
    temp_counter: usize,
    unsupported: usize,
}

impl<'a> Lifter<'a> {
    fn new(image: &'a BinaryImage, resolver: &'a Resolver) -> Self {
        let bitness = if image.arch == Architecture::X86 { 32 } else { 64 };
        let arg_regs = calling_convention_registers(image);
        let mut env = HashMap::new();
        for (index, reg) in arg_regs.iter().enumerate() {
            env.insert(*reg, Expr::Arg(index as u32));
        }
        let arg_written = vec![false; arg_regs.len()];
        Self {
            image,
            resolver,
            bitness,
            env,
            arg_regs,
            arg_written,
            push_stack: Vec::new(),
            stmts: Vec::new(),
            call_targets: Vec::new(),
            string_refs: Vec::new(),
            notes: Vec::new(),
            compare: None,
            temp_counter: 0,
            unsupported: 0,
        }
    }

    fn note(&mut self, text: String) {
        if self.notes.len() < 8 {
            self.notes.push(text);
        }
    }

    fn accumulator(&self) -> Register {
        // `full_register()` normalizes 32-bit registers (eax) to rax.
        Register::RAX
    }

    fn read_reg(&self, reg: Register) -> Expr {
        if !reg.is_gpr() && !reg.is_vector_register() {
            return Expr::Unknown(register_label(reg));
        }
        let full = reg.full_register();
        self.env.get(&full).cloned().unwrap_or_else(|| {
            Expr::Unknown(if reg.is_gpr() {
                gpr_name(full)
            } else {
                register_label(reg)
            })
        })
    }

    fn set_reg(&mut self, reg: Register, value: Expr) {
        if !reg.is_gpr() && !reg.is_vector_register() {
            return;
        }
        let full = reg.full_register();
        // Stack and frame pointers are tracked structurally instead of
        // symbolically: dropping writes to them strips prologue/epilogue noise.
        if matches!(full, Register::RSP | Register::RBP | Register::RIP) {
            return;
        }
        self.env.insert(full, value);
        if reg.is_gpr() {
            if let Some(index) = self.arg_regs.iter().position(|&r| r == full) {
                self.arg_written[index] = true;
            }
        }
    }

    fn global_name(&self, address: u64) -> Option<String> {
        if let Some(name) = self.resolver.import_slots.get(&address) {
            return Some(name.clone());
        }
        if let Some(name) = self.resolver.data_symbol(address) {
            return Some(name.to_owned());
        }
        if let Some(name) = self.resolver.thunks.get(&address) {
            return Some(name.clone());
        }
        self.resolver.function_names.get(&address).cloned()
    }

    fn memory_ref(&self, instruction: &Instruction) -> MemRef {
        if instruction.is_ip_rel_memory_operand() {
            let address = instruction.ip_rel_memory_address();
            return MemRef::Global {
                address,
                name: self.global_name(address),
            };
        }
        let base = instruction.memory_base();
        let index = instruction.memory_index();
        let scale = instruction.memory_index_scale();
        let displacement = signed_displacement(instruction, self.bitness);
        let arg_offset: i64 = if self.bitness == 64 { 16 } else { 8 };
        let slot_size: i64 = if self.bitness == 64 { 8 } else { 4 };

        if base != Register::None {
            let base_full = base.full_register();
            if base_full == Register::RBP {
                if displacement < 0 {
                    return MemRef::Local(format!("var_{:x}", displacement.unsigned_abs()));
                }
                if displacement >= arg_offset {
                    let delta = displacement - arg_offset;
                    if delta % slot_size == 0 {
                        let slot = (delta / slot_size) as u32;
                        // The first stack slot follows the register argument
                        // area. PE64 has four register home slots, while
                        // SysV/Mach-O has six integer argument registers.
                        // In 32-bit mode there are no register arguments, so
                        // the base is zero as well.
                        let stack_base = self.arg_regs.len() as u32;
                        return MemRef::Arg(stack_base + slot);
                    }
                }
            }
            if base_full == Register::RSP && displacement >= 0 {
                return MemRef::Local(format!("stack_{:x}", displacement as u64));
            }
        }

        if base == Register::None && index == Register::None {
            // With no base or index this is an absolute address. In 32-bit
            // mode it is an unsigned 32-bit value (so 0x80000000 must not be
            // sign-extended); in 64-bit mode keep iced's raw displacement.
            let raw = instruction.memory_displacement64();
            let address = if self.bitness == 32 {
                u64::from(raw as u32)
            } else {
                raw
            };
            return MemRef::Global {
                address,
                name: self.global_name(address),
            };
        }

        let mut expr = if base == Register::None {
            Expr::Const(0)
        } else {
            self.read_reg_operand(base)
        };
        if index != Register::None {
            let mut index_expr = self.read_reg_operand(index);
            if scale > 1 {
                index_expr = Expr::binary(
                    BinOp::Mul,
                    index_expr,
                    Expr::Const(i64::from(scale)),
                );
            }
            expr = if matches!(expr, Expr::Const(0)) {
                index_expr
            } else {
                Expr::binary(BinOp::Add, expr, index_expr)
            };
        }
        if displacement != 0 {
            expr = Expr::binary(BinOp::Add, expr, Expr::Const(displacement));
        }
        MemRef::Address(expr)
    }

    fn read_reg_operand(&self, reg: Register) -> Expr {
        let full = reg.full_register();
        if full == Register::RSP || full == Register::RBP {
            return Expr::Unknown(gpr_name(full));
        }
        self.read_reg(reg)
    }

    fn read_memory(&mut self, mem: MemRef) -> Expr {
        match mem {
            MemRef::Arg(index) => Expr::Arg(index),
            MemRef::Local(name) => Expr::Ident(name),
            MemRef::Global { address, name } => {
                if let Some(slot_name) = &name {
                    if self.resolver.import_slots.get(&address).is_some() {
                        return Expr::Addr {
                            address,
                            name: Some(slot_name.clone()),
                        };
                    }
                }
                if let Some(symbol) = self.resolver.data_symbol(address) {
                    return Expr::Ident(symbol.to_owned());
                }
                if let Some(name) = &name {
                    return Expr::Addr {
                        address,
                        name: Some(name.clone()),
                    };
                }
                Expr::deref(Expr::Addr { address, name: None })
            }
            MemRef::Address(address) => Expr::deref(address),
        }
    }

    fn address_expression(&mut self, address: u64, name: Option<String>) -> Expr {
        if let Some(text) = self.resolver.resolve_string(self.image, address) {
            if !self.string_refs.contains(&text) {
                self.string_refs.push(text.clone());
            }
            return Expr::Str(text);
        }
        let resolved = name.or_else(|| self.global_name(address));
        Expr::Addr {
            address,
            name: resolved,
        }
    }

    fn eval_operand(&mut self, instruction: &Instruction, index: u32) -> Expr {
        let kind = instruction.op_kind(index);
        match kind {
            OpKind::Register => self.read_reg(instruction.op_register(index)),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Expr::Unknown(format!("0x{:x}", instruction.near_branch_target()))
            }
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => Expr::Const(instruction.immediate(index) as i64),
            OpKind::Memory => {
                let mem = self.memory_ref(instruction);
                self.read_memory(mem)
            }
            _ => Expr::Unknown(format!("op{index}")),
        }
    }

    fn destination(&mut self, instruction: &Instruction, index: u32) -> Dst {
        let kind = instruction.op_kind(index);
        match kind {
            OpKind::Register => {
                let reg = instruction.op_register(index);
                if reg.is_gpr() || reg.is_vector_register() {
                    Dst::Reg(reg)
                } else {
                    Dst::Ignore
                }
            }
            OpKind::Memory => match self.memory_ref(instruction) {
                MemRef::Local(name) => Dst::Local(name),
                MemRef::Arg(index) => Dst::Arg(index),
                MemRef::Global { address, name } => Dst::Address(Expr::Addr {
                    address,
                    name: name.or_else(|| self.global_name(address)),
                }),
                MemRef::Address(expr) => Dst::Address(expr),
            },
            _ => Dst::Ignore,
        }
    }

    fn write(&mut self, dst: Dst, value: Expr) {
        match dst {
            Dst::Reg(reg) => self.set_reg(reg, value),
            Dst::Local(name) => self.stmts.push(Stmt::Assign { dst: name, value }),
            Dst::Arg(index) => self.stmts.push(Stmt::Assign {
                dst: format!("arg{index}"),
                value,
            }),
            Dst::Address(address) => self.stmts.push(Stmt::Store {
                address,
                value,
            }),
            Dst::Ignore => {
                self.unsupported += 1;
            }
        }
    }

    fn binary_op(&mut self, instruction: &Instruction, op: BinOp) {
        if instruction.op_count() < 2 {
            return;
        }
        let src = self.eval_operand(instruction, 1);
        let dst = self.destination(instruction, 0);
        let lhs = match &dst {
            Dst::Reg(reg) => self.read_reg(*reg),
            Dst::Local(name) => Expr::Ident(name.clone()),
            Dst::Arg(index) => Expr::Arg(*index),
            Dst::Address(addr) => Expr::deref(addr.clone()),
            Dst::Ignore => return,
        };
        let value = if op == BinOp::Xor && lhs == src {
            Expr::Const(0)
        } else {
            Expr::binary(op, lhs, src)
        };
        self.write(dst, value);
    }

    fn operand_bits(&self, instruction: &Instruction) -> u32 {
        if instruction.op_count() == 0 {
            return self.bitness;
        }
        match instruction.op_kind(0) {
            OpKind::Register => (instruction.op0_register().size() as u32) * 8,
            OpKind::Memory => (instruction.memory_size().size() as u32) * 8,
            _ => self.bitness,
        }
    }

    fn shift_op(&mut self, instruction: &Instruction, op: BinOp) {
        if instruction.op_count() < 2 {
            return;
        }
        let bits = self.operand_bits(instruction);
        // x86 masks the shift count to 5 bits for 8/16/32-bit operands and
        // 6 bits for 64-bit operands.
        let mask = if bits >= 64 { 63 } else { 31 };
        let src = self.eval_operand(instruction, 1);
        let src = Expr::binary(BinOp::And, src, Expr::Const(mask));
        let dst = self.destination(instruction, 0);
        let lhs = match &dst {
            Dst::Reg(reg) => self.read_reg(*reg),
            Dst::Local(name) => Expr::Ident(name.clone()),
            Dst::Arg(index) => Expr::Arg(*index),
            Dst::Address(addr) => Expr::deref(addr.clone()),
            Dst::Ignore => return,
        };
        self.write(dst, Expr::binary(op, lhs, src));
    }

    fn gather_call_args(&mut self) -> Vec<Expr> {
        let mut args = Vec::new();
        if self.bitness == 64 {
            if let Some(last) = self.arg_written.iter().rposition(|&written| written) {
                for index in 0..=last {
                    let reg = self.arg_regs[index];
                    let value = self.env.get(&reg).cloned().unwrap_or(Expr::Arg(index as u32));
                    args.push(value);
                }
            }
        } else {
            let mut pushed = std::mem::take(&mut self.push_stack);
            pushed.reverse();
            args.extend(pushed);
        }
        args
    }

    fn reset_after_call(&mut self, temp: &str) {
        let caller_saved: &[Register] = if self.bitness == 64 {
            &[
                Register::RAX,
                Register::RCX,
                Register::RDX,
                Register::RSI,
                Register::RDI,
                Register::R8,
                Register::R9,
                Register::R10,
                Register::R11,
            ]
        } else {
            &[Register::RAX, Register::RCX, Register::RDX]
        };
        for &reg in caller_saved {
            self.env
                .insert(reg, Expr::Unknown(gpr_name(reg).to_owned()));
        }
        for (index, reg) in self.arg_regs.iter().enumerate() {
            self.env.insert(*reg, Expr::Arg(index as u32));
        }
        for written in &mut self.arg_written {
            *written = false;
        }
        // Vector registers are volatile across calls; drop their symbolic
        // values rather than carrying stale packed data across the call.
        self.env.retain(|reg, _| !reg.is_vector_register());
        self.compare = None;
        self.env
            .insert(self.accumulator(), Expr::Ident(temp.to_owned()));
    }

    fn emit_call(&mut self, name: String, args: Vec<Expr>) -> String {
        let temp = format!("t{}", self.temp_counter);
        self.temp_counter += 1;
        if !self.call_targets.contains(&name) {
            self.call_targets.push(name.clone());
        }
        self.stmts.push(Stmt::Assign {
            dst: temp.clone(),
            value: Expr::call(name, args),
        });
        self.reset_after_call(&temp);
        temp
    }

    fn resolve_direct_call(&mut self, target: u64, ip: u64) -> String {
        let name = self.resolver.resolve_call_target(target);
        if name.starts_with("sub_") && !self.resolver.function_names.contains_key(&target) {
            self.note(format!(
                "call to unresolved address 0x{target:x} at 0x{ip:x}"
            ));
        }
        name
    }

    fn indirect_call_name(&mut self, instruction: &Instruction, ip: u64) -> String {
        if instruction.op_count() == 0 {
            return self.unresolved_indirect(ip);
        }
        match instruction.op_kind(0) {
            OpKind::Register => {
                let reg = instruction.op_register(0);
                match self.read_reg(reg) {
                    Expr::Addr { name: Some(name), .. } | Expr::Ident(name) => name,
                    _ => self.unresolved_indirect(ip),
                }
            }
            OpKind::Memory => {
                let mem = self.memory_ref(instruction);
                match mem {
                    MemRef::Global { address, name } => name
                        .filter(|_| {
                            self.resolver.import_slots.contains_key(&address)
                                || self.resolver.data_symbol(address).is_none()
                        })
                        .unwrap_or_else(|| self.unresolved_indirect(ip)),
                    MemRef::Address(addr) => match addr {
                        Expr::Addr { name: Some(name), .. } | Expr::Ident(name) => name,
                        _ => self.unresolved_indirect(ip),
                    },
                    _ => self.unresolved_indirect(ip),
                }
            }
            _ => self.unresolved_indirect(ip),
        }
    }

    fn unresolved_indirect(&mut self, ip: u64) -> String {
        self.note(format!(
            "unresolved indirect call at 0x{ip:x} (rendered as `indirect_call`)"
        ));
        "indirect_call".to_owned()
    }

    fn handle_call(&mut self, instruction: &Instruction) {
        let args = self.gather_call_args();
        let ip = instruction.ip();
        let name = if instruction.op_count() > 0
            && matches!(
                instruction.op_kind(0),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
            let target = instruction.near_branch_target();
            self.resolve_direct_call(target, ip)
        } else {
            self.indirect_call_name(instruction, ip)
        };
        self.emit_call(name, args);
    }

    fn read_float_constant(&self, address: u64, width: usize) -> Option<Expr> {
        if !self.image.little_endian {
            return None;
        }
        for section in &self.image.sections {
            if !section.contains_address(address) {
                continue;
            }
            let offset = usize::try_from(address.saturating_sub(section.address)).ok()?;
            let end = offset.checked_add(width)?;
            let bytes = section.data.get(offset..end)?;
            let bits = match width {
                4 => {
                    let raw: [u8; 4] = bytes.try_into().ok()?;
                    f64::from(f32::from_le_bytes(raw)).to_bits()
                }
                8 => {
                    let raw: [u8; 8] = bytes.try_into().ok()?;
                    u64::from_le_bytes(raw)
                }
                _ => return None,
            };
            return Some(Expr::Float(bits));
        }
        None
    }

    fn handle_move(&mut self, instruction: &Instruction, float_width: Option<usize>) {
        if instruction.op_count() < 2 {
            return;
        }
        let src = if let Some(width) = float_width {
            if instruction.op_kind(1) == OpKind::Memory {
                match self.memory_ref(instruction) {
                    MemRef::Global { address, name: None } => self
                        .read_float_constant(address, width)
                        .unwrap_or_else(|| self.eval_operand(instruction, 1)),
                    _ => self.eval_operand(instruction, 1),
                }
            } else {
                self.eval_operand(instruction, 1)
            }
        } else {
            self.eval_operand(instruction, 1)
        };
        let dst = self.destination(instruction, 0);
        self.write(dst, src);
    }

    fn handle_vector_pack(&mut self, instruction: &Instruction) {
        if instruction.op_count() < 2 {
            return;
        }
        let dst = self.destination(instruction, 0);
        let lhs = match &dst {
            Dst::Reg(reg) => self.read_reg(*reg),
            Dst::Local(name) => Expr::Ident(name.clone()),
            Dst::Arg(index) => Expr::Arg(*index),
            Dst::Address(addr) => Expr::deref(addr.clone()),
            Dst::Ignore => return,
        };
        let src = self.eval_operand(instruction, 1);
        let value = if lhs == src {
            lhs
        } else if matches!(lhs, Expr::Const(0)) && matches!(src, Expr::Const(0)) {
            Expr::Const(0)
        } else if matches!(src, Expr::Const(0)) {
            lhs
        } else if matches!(lhs, Expr::Const(0)) {
            src
        } else {
            // Keep both packed halves visible in the reconstructed value.
            Expr::binary(BinOp::Or, lhs, src)
        };
        self.write(dst, value);
    }

    fn handle_return(&mut self) {
        let value = self.read_reg(self.accumulator());
        match value {
            Expr::Unknown(_) => self.stmts.push(Stmt::Return(None)),
            other => self.stmts.push(Stmt::Return(Some(other))),
        }
        self.compare = None;
    }

    fn branch_condition(&mut self, op: CmpOp) -> Expr {
        match self.compare.take() {
            Some((lhs, rhs, is_test, bits)) => {
                let (lhs, rhs) = unsigned_operands(op, lhs, rhs, bits);
                if is_test {
                    let combined = if lhs == rhs {
                        lhs
                    } else {
                        Expr::binary(BinOp::And, lhs, rhs)
                    };
                    Expr::cmp(op, combined, Expr::Const(0))
                } else {
                    Expr::cmp(op, lhs, rhs)
                }
            }
            None => Expr::Unknown(format!("condition {op:?}")),
        }
    }

    fn handle_setcc(&mut self, instruction: &Instruction, op: CmpOp) {
        let Some((lhs, rhs, is_test, bits)) = self.compare.clone() else {
            return;
        };
        let (lhs, rhs) = unsigned_operands(op, lhs, rhs, bits);
        let condition = if is_test {
            let combined = if lhs == rhs {
                lhs
            } else {
                Expr::binary(BinOp::And, lhs, rhs)
            };
            Expr::cmp(op, combined, Expr::Const(0))
        } else {
            Expr::cmp(op, lhs, rhs)
        };
        let dst = self.destination(instruction, 0);
        self.write(dst, condition);
    }

    fn lift_instruction(&mut self, instruction: &Instruction, range: &FunctionSpan) -> bool {
        let ip = instruction.ip();
        let mnemonic = instruction.mnemonic();
        let flow = instruction.flow_control();

        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
            self.handle_call(instruction);
            return true;
        }
        if flow == FlowControl::Return {
            self.handle_return();
            return false;
        }
        if flow == FlowControl::ConditionalBranch {
            let target = instruction.near_branch_target();
            let condition = if let Some(op) = condition_operator(mnemonic) {
                self.branch_condition(op)
            } else {
                self.note(format!(
                    "unsupported conditional branch `{mnemonic:?}` at 0x{ip:x}"
                ));
                Expr::Unknown(format!("condition {mnemonic:?}"))
            };
            if target >= range.start && target < range.end {
                self.stmts.push(Stmt::IfGoto {
                    cond: condition,
                    target: format!("L_{target:x}"),
                });
            } else {
                self.note(format!(
                    "conditional branch at 0x{ip:x} targets 0x{target:x} outside function"
                ));
            }
            return true;
        }
        if flow == FlowControl::UnconditionalBranch {
            let target = instruction.near_branch_target();
            let direct = matches!(
                instruction.op_kind(0),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            );
            if direct && target >= range.start && target < range.end {
                self.stmts.push(Stmt::Goto(format!("L_{target:x}")));
            } else if direct {
                // A jump outside this function is not a call. In particular,
                // do not invent a call result and a return value for a tail
                // jump; preserve the boundary crossing as an explicit note.
                self.note(format!(
                    "unconditional branch at 0x{ip:x} targets 0x{target:x} outside function"
                ));
                self.stmts.push(Stmt::Comment(format!(
                    "jmp 0x{target:x} (outside function; tail jump not reconstructed)"
                )));
            } else {
                self.stmts.push(Stmt::Return(None));
            }
            return false;
        }
        if flow == FlowControl::IndirectBranch {
            self.stmts.push(Stmt::Return(None));
            return false;
        }

        match mnemonic {
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => {}
            Mnemonic::Int3 | Mnemonic::Ud2 => return false,
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                if instruction.op_count() < 2 {
                    return true;
                }
                let src = self.eval_operand(instruction, 1);
                let dst = self.destination(instruction, 0);
                self.write(dst, src);
            }
            Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movd
            | Mnemonic::Movq => self.handle_move(instruction, None),
            Mnemonic::Movsd => self.handle_move(instruction, Some(8)),
            Mnemonic::Movss => self.handle_move(instruction, Some(4)),
            Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd => {
                self.binary_op(instruction, BinOp::Xor);
            }
            Mnemonic::Pand | Mnemonic::Andps | Mnemonic::Andpd => {
                self.binary_op(instruction, BinOp::And);
            }
            Mnemonic::Por | Mnemonic::Orps | Mnemonic::Orpd => {
                self.binary_op(instruction, BinOp::Or);
            }
            Mnemonic::Addss
            | Mnemonic::Addsd
            | Mnemonic::Addps
            | Mnemonic::Addpd
            | Mnemonic::Paddb
            | Mnemonic::Paddw
            | Mnemonic::Paddd
            | Mnemonic::Paddq => self.binary_op(instruction, BinOp::Add),
            Mnemonic::Subss
            | Mnemonic::Subsd
            | Mnemonic::Subps
            | Mnemonic::Subpd
            | Mnemonic::Psubb
            | Mnemonic::Psubw
            | Mnemonic::Psubd
            | Mnemonic::Psubq => self.binary_op(instruction, BinOp::Sub),
            Mnemonic::Mulss | Mnemonic::Mulsd | Mnemonic::Mulps | Mnemonic::Mulpd => {
                self.binary_op(instruction, BinOp::Mul);
            }
            Mnemonic::Divss | Mnemonic::Divsd | Mnemonic::Divps | Mnemonic::Divpd => {
                self.binary_op(instruction, BinOp::Div);
            }
            Mnemonic::Unpcklpd
            | Mnemonic::Unpckhpd
            | Mnemonic::Unpcklps
            | Mnemonic::Unpckhps
            | Mnemonic::Punpcklqdq
            | Mnemonic::Punpckhqdq
            | Mnemonic::Punpckldq
            | Mnemonic::Punpckhdq => self.handle_vector_pack(instruction),
            Mnemonic::Cvtsd2ss
            | Mnemonic::Cvtss2sd
            | Mnemonic::Cvtsi2sd
            | Mnemonic::Cvtsi2ss
            | Mnemonic::Cvtsd2si
            | Mnemonic::Cvttsd2si
            | Mnemonic::Cvtss2si
            | Mnemonic::Cvttss2si => self.handle_move(instruction, None),
            Mnemonic::Lea => {
                if instruction.op_count() < 2 {
                    return true;
                }
                let mem = self.memory_ref(instruction);
                let value = match mem {
                    MemRef::Global { address, name } => {
                        self.address_expression(address, name)
                    }
                    MemRef::Local(name) => Expr::addr_of(Expr::Ident(name)),
                    MemRef::Arg(index) => Expr::addr_of(Expr::Arg(index)),
                    MemRef::Address(expr) => expr,
                };
                let dst = self.destination(instruction, 0);
                self.write(dst, value);
            }
            Mnemonic::Add => self.binary_op(instruction, BinOp::Add),
            Mnemonic::Sub => self.binary_op(instruction, BinOp::Sub),
            Mnemonic::And => self.binary_op(instruction, BinOp::And),
            Mnemonic::Or => self.binary_op(instruction, BinOp::Or),
            Mnemonic::Xor => self.binary_op(instruction, BinOp::Xor),
            Mnemonic::Shl => self.shift_op(instruction, BinOp::Shl),
            Mnemonic::Shr => self.shift_op(instruction, BinOp::Shr),
            Mnemonic::Sar => self.shift_op(instruction, BinOp::Sar),
            Mnemonic::Imul => self.handle_imul(instruction),
            Mnemonic::Neg | Mnemonic::Not => {
                if instruction.op_count() < 1 {
                    return true;
                }
                let dst = self.destination(instruction, 0);
                let current = match &dst {
                    Dst::Reg(reg) => self.read_reg(*reg),
                    Dst::Local(name) => Expr::Ident(name.clone()),
                    Dst::Arg(index) => Expr::Arg(*index),
                    Dst::Address(addr) => Expr::deref(addr.clone()),
                    Dst::Ignore => return true,
                };
                let op = if mnemonic == Mnemonic::Neg {
                    UnOp::Neg
                } else {
                    UnOp::BitNot
                };
                self.write(dst, Expr::unary(op, current));
            }
            Mnemonic::Inc | Mnemonic::Dec => {
                if instruction.op_count() < 1 {
                    return true;
                }
                let dst = self.destination(instruction, 0);
                let current = match &dst {
                    Dst::Reg(reg) => self.read_reg(*reg),
                    Dst::Local(name) => Expr::Ident(name.clone()),
                    Dst::Arg(index) => Expr::Arg(*index),
                    Dst::Address(addr) => Expr::deref(addr.clone()),
                    Dst::Ignore => return true,
                };
                let op = if mnemonic == Mnemonic::Inc {
                    BinOp::Add
                } else {
                    BinOp::Sub
                };
                self.write(dst, Expr::binary(op, current, Expr::Const(1)));
            }
            Mnemonic::Cmp
            | Mnemonic::Ucomisd
            | Mnemonic::Ucomiss
            | Mnemonic::Comisd
            | Mnemonic::Comiss => {
                if instruction.op_count() >= 2 {
                    let lhs = self.eval_operand(instruction, 0);
                    let rhs = self.eval_operand(instruction, 1);
                    let bits = self.operand_bits(instruction);
                    self.compare = Some((lhs, rhs, false, bits));
                }
            }
            Mnemonic::Test => {
                if instruction.op_count() >= 2 {
                    let lhs = self.eval_operand(instruction, 0);
                    let rhs = self.eval_operand(instruction, 1);
                    let bits = self.operand_bits(instruction);
                    self.compare = Some((lhs, rhs, true, bits));
                }
            }
            Mnemonic::Push => {
                if self.bitness == 32 && instruction.op_count() >= 1 {
                    let skip = if instruction.op_kind(0) == OpKind::Register {
                        let full = instruction.op_register(0).full_register();
                        matches!(full, Register::RBP | Register::RSP)
                    } else {
                        false
                    };
                    if !skip {
                        let value = self.eval_operand(instruction, 0);
                        self.push_stack.push(value);
                    }
                }
            }
            Mnemonic::Pop => {
                if self.bitness == 32 && instruction.op_count() >= 1 {
                    let op = instruction.op_register(0);
                    let skip = matches!(op.full_register(), Register::RBP | Register::RSP);
                    if !skip {
                        if let Some(value) = self.push_stack.pop() {
                            self.set_reg(op, value);
                        }
                    }
                }
            }
            Mnemonic::Cdqe | Mnemonic::Cwde | Mnemonic::Cbw | Mnemonic::Cdq | Mnemonic::Cqo => {}
            Mnemonic::Leave => {}
            _ => {
                if let Some(op) = setcc_operator(mnemonic) {
                    self.handle_setcc(instruction, op);
                } else if matches!(
                    mnemonic,
                    Mnemonic::Seto
                        | Mnemonic::Setno
                        | Mnemonic::Sets
                        | Mnemonic::Setns
                        | Mnemonic::Setp
                        | Mnemonic::Setnp
                ) {
                    self.note(format!(
                        "unsupported conditional set `{mnemonic:?}` at 0x{ip:x}"
                    ));
                    let dst = self.destination(instruction, 0);
                    self.write(dst, Expr::Unknown(format!("{mnemonic:?} result")));
                } else {
                    self.unsupported += 1;
                    if self.unsupported <= 3 {
                        self.note(format!(
                            "skipped unsupported instruction `{mnemonic:?}` at 0x{ip:x}"
                        ));
                    }
                }
            }
        }
        true
    }

    fn handle_imul(&mut self, instruction: &Instruction) {
        match instruction.op_count() {
            1 => {
                let src = self.eval_operand(instruction, 0);
                let acc = self.read_reg(self.accumulator());
                self.set_reg(self.accumulator(), Expr::binary(BinOp::Mul, acc, src));
            }
            2 => {
                let dst = self.destination(instruction, 0);
                let lhs = match &dst {
                    Dst::Reg(reg) => self.read_reg(*reg),
                    _ => self.eval_operand(instruction, 0),
                };
                let rhs = self.eval_operand(instruction, 1);
                self.write(dst, Expr::binary(BinOp::Mul, lhs, rhs));
            }
            3 => {
                let lhs = self.eval_operand(instruction, 1);
                let rhs = self.eval_operand(instruction, 2);
                let dst = self.destination(instruction, 0);
                self.write(dst, Expr::binary(BinOp::Mul, lhs, rhs));
            }
            _ => {}
        }
    }
}

fn calling_convention_registers(image: &BinaryImage) -> Vec<Register> {
    if image.arch != Architecture::X86_64 {
        return Vec::new();
    }
    if image.format == BinaryFormat::Pe {
        vec![Register::RCX, Register::RDX, Register::R8, Register::R9]
    } else {
        vec![
            Register::RDI,
            Register::RSI,
            Register::RDX,
            Register::RCX,
            Register::R8,
            Register::R9,
        ]
    }
}

fn condition_operator(mnemonic: Mnemonic) -> Option<CmpOp> {
    Some(match mnemonic {
        Mnemonic::Je => CmpOp::Eq,
        Mnemonic::Jne => CmpOp::Ne,
        Mnemonic::Jl => CmpOp::Lt,
        Mnemonic::Jle => CmpOp::Le,
        Mnemonic::Jg => CmpOp::Gt,
        Mnemonic::Jge => CmpOp::Ge,
        Mnemonic::Jb => CmpOp::Ult,
        Mnemonic::Jbe => CmpOp::Ule,
        Mnemonic::Ja => CmpOp::Ugt,
        Mnemonic::Jae => CmpOp::Uge,
        _ => return None,
    })
}

fn setcc_operator(mnemonic: Mnemonic) -> Option<CmpOp> {
    Some(match mnemonic {
        Mnemonic::Sete => CmpOp::Eq,
        Mnemonic::Setne => CmpOp::Ne,
        Mnemonic::Setl => CmpOp::Lt,
        Mnemonic::Setle => CmpOp::Le,
        Mnemonic::Setg => CmpOp::Gt,
        Mnemonic::Setge => CmpOp::Ge,
        Mnemonic::Setb => CmpOp::Ult,
        Mnemonic::Setbe => CmpOp::Ule,
        Mnemonic::Seta => CmpOp::Ugt,
        Mnemonic::Setae => CmpOp::Uge,
        _ => return None,
    })
}

fn signed_displacement(instruction: &Instruction, bitness: u32) -> i64 {
    let raw = instruction.memory_displacement64();
    let base = instruction.memory_base();
    let index = instruction.memory_index();
    // 32-bit addressing (native 32-bit mode or a 64-bit address-size
    // override) stores a zero-extended disp32 that must be interpreted as a
    // signed displacement. 64-bit addressing is already sign-extended by iced.
    let address_32 = bitness == 32
        || (base != Register::None && base.size() == 4)
        || (index != Register::None && index.size() == 4);
    if address_32 {
        i64::from(raw as u32 as i32)
    } else {
        raw as i64
    }
}

/// Zero-extend operands of unsigned comparisons to their instruction width.
fn unsigned_operands(op: CmpOp, lhs: Expr, rhs: Expr, bits: u32) -> (Expr, Expr) {
    if bits >= 64
        || !matches!(
            op,
            CmpOp::Ult | CmpOp::Ule | CmpOp::Ugt | CmpOp::Uge
        )
    {
        return (lhs, rhs);
    }
    let mask = match bits {
        0..=8 => 0xff,
        9..=16 => 0xffff,
        _ => 0xffff_ffff,
    };
    (
        Expr::binary(BinOp::And, lhs, Expr::Const(mask)),
        Expr::binary(BinOp::And, rhs, Expr::Const(mask)),
    )
}

fn gpr_name(reg: Register) -> String {
    match reg.full_register() {
        Register::RAX => "rax",
        Register::RBX => "rbx",
        Register::RCX => "rcx",
        Register::RDX => "rdx",
        Register::RSI => "rsi",
        Register::RDI => "rdi",
        Register::RBP => "rbp",
        Register::RSP => "rsp",
        Register::R8 => "r8",
        Register::R9 => "r9",
        Register::R10 => "r10",
        Register::R11 => "r11",
        Register::R12 => "r12",
        Register::R13 => "r13",
        Register::R14 => "r14",
        Register::R15 => "r15",
        Register::RIP => "rip",
        _ => "reg",
    }
    .to_owned()
}

fn register_label(reg: Register) -> String {
    if reg.is_gpr() {
        gpr_name(reg)
    } else {
        format!("{reg:?}").to_ascii_lowercase()
    }
}

fn exec_section_for<'a>(image: &'a BinaryImage, address: u64) -> Option<&'a SectionInfo> {
    image
        .executable_sections()
        .find(|section| section.contains_address(address))
}

fn decode_range(
    image: &BinaryImage,
    range: &FunctionSpan,
) -> Vec<Instruction> {
    let Some(section) = exec_section_for(image, range.start) else {
        return Vec::new();
    };
    let Some(start_offset) = usize::try_from(range.start.saturating_sub(section.address)).ok()
    else {
        return Vec::new();
    };
    if start_offset >= section.data.len() {
        return Vec::new();
    }
    let section_end = section
        .address
        .saturating_add(section.data.len() as u64)
        .min(range.end.max(range.start + 1));
    let end_in_section = section_end.saturating_sub(range.start);
    let available = section.data.len().saturating_sub(start_offset);
    let length = usize::try_from(end_in_section)
        .unwrap_or(available)
        .min(available);
    let code = &section.data[start_offset..start_offset + length];
    let bitness = if image.arch == Architecture::X86 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, code, range.start, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    let mut instruction = Instruction::default();
    while decoder.can_decode() && instructions.len() < 8192 {
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            break;
        }
        if instruction.ip() >= range.end {
            break;
        }
        instructions.push(instruction);
    }
    instructions
}

/// Lift one recovered function range into an IR [`Function`].
pub fn lift_function(
    image: &BinaryImage,
    range: &FunctionSpan,
    resolver: &Resolver,
) -> Function {
    let instructions = decode_range(image, range);
    let mut labels: HashSet<u64> = HashSet::new();
    for instruction in &instructions {
        let flow = instruction.flow_control();
        if matches!(
            flow,
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) {
            let target = instruction.near_branch_target();
            if target >= range.start && target < range.end {
                labels.insert(target);
            }
        }
    }

    let mut lifter = Lifter::new(image, resolver);
    let mut emitted_labels: HashSet<u64> = HashSet::new();
    let mut reachable = true;

    for instruction in &instructions {
        let ip = instruction.ip();
        if labels.contains(&ip) {
            if emitted_labels.insert(ip) {
                lifter.stmts.push(Stmt::Label(format!("L_{ip:x}")));
            }
            reachable = true;
        }
        if !reachable {
            continue;
        }
        if instruction.mnemonic() == Mnemonic::Int3 || instruction.mnemonic() == Mnemonic::Ud2 {
            break;
        }
        if !lifter.lift_instruction(instruction, range) {
            reachable = false;
        }
    }

    // Make sure every referenced label is defined even if decoding stopped
    // early (for example on trailing padding).
    let mut missing: Vec<u64> = labels
        .iter()
        .copied()
        .filter(|label| !emitted_labels.contains(label))
        .collect();
    missing.sort_unstable();
    for label in missing {
        lifter.stmts.push(Stmt::Label(format!("L_{label:x}")));
    }

    if !matches!(lifter.stmts.last(), Some(Stmt::Return(_))) {
        lifter.stmts.push(Stmt::Return(None));
    }

    let params = max_arg_used(&lifter.stmts).map_or(0, |max| max + 1);
    let returns_value = lifter.stmts.iter().any(|stmt| match stmt {
        Stmt::Return(Some(Expr::Unknown(_))) | Stmt::Return(None) => false,
        // A leftover call-result temporary at function exit is usually a
        // void function whose last call happened to write RAX; do not turn
        // that into a fabricated return value.
        Stmt::Return(Some(Expr::Ident(name))) if is_call_temp_name(name) => false,
        Stmt::Return(Some(_)) => true,
        _ => false,
    });

    Function {
        address: range.start,
        size: range.end.saturating_sub(range.start),
        name: range.name.clone(),
        raw_name: range.raw_name.clone(),
        class: range.class,
        params,
        returns_value,
        statements: lifter.stmts,
        instruction_count: instructions.len(),
        call_targets: lifter.call_targets,
        string_refs: lifter.string_refs,
        notes: lifter.notes,
    }
}

fn is_call_temp_name(name: &str) -> bool {
    name.strip_prefix('t').is_some_and(|rest| {
        !rest.is_empty() && rest.chars().all(|ch| ch.is_ascii_digit())
    })
}

fn max_arg_used(statements: &[Stmt]) -> Option<u32> {
    let mut max = None;
    for statement in statements {
        match statement {
            Stmt::Assign { value, .. } => expr_arg_max(value, &mut max),
            Stmt::Store { address, value } => {
                expr_arg_max(address, &mut max);
                expr_arg_max(value, &mut max);
            }
            Stmt::Eval(expr) => expr_arg_max(expr, &mut max),
            Stmt::IfGoto { cond, .. } => expr_arg_max(cond, &mut max),
            Stmt::Return(Some(expr)) => expr_arg_max(expr, &mut max),
            Stmt::Return(None) | Stmt::Goto(_) | Stmt::Label(_) | Stmt::Comment(_) => {}
        }
    }
    max
}

fn expr_arg_max(expr: &Expr, max: &mut Option<u32>) {
    match expr {
        Expr::Arg(index) => {
            *max = Some((*max).map_or(*index, |current| current.max(*index)));
        }
        Expr::Bin { lhs, rhs, .. } | Expr::Cmp { lhs, rhs, .. } => {
            expr_arg_max(lhs, max);
            expr_arg_max(rhs, max);
        }
        Expr::Unary { expr, .. } => expr_arg_max(expr, max),
        Expr::Deref(expr) | Expr::AddrOf(expr) => expr_arg_max(expr, max),
        Expr::Call { args, .. } => {
            for arg in args {
                expr_arg_max(arg, max);
            }
        }
        Expr::Const(_)
        | Expr::Float(_)
        | Expr::Ident(_)
        | Expr::Str(_)
        | Expr::Addr { .. }
        | Expr::Unknown(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::ir::FunctionClass;

    fn synthetic_image(format: BinaryFormat, code: Vec<u8>) -> BinaryImage {
        BinaryImage {
            path: "synthetic".into(),
            format,
            arch: Architecture::X86_64,
            bits: 64,
            little_endian: true,
            entry_point: 0x1000,
            image_base: 0,
            sections: vec![SectionInfo {
                name: ".text".to_owned(),
                address: 0x1000,
                size: code.len() as u64,
                file_offset: Some(0),
                data: code,
                executable: true,
                writable: false,
            }],
            symbols: Vec::new(),
            imports: Vec::new(),
            libraries: Vec::new(),
            strings: Vec::new(),
            go_buildinfo: None,
            rich_header: None,
            pyc_info: None,
            warnings: Vec::new(),
            raw: Vec::new(),
        }
    }

    fn decode(code: &[u8]) -> Instruction {
        let mut decoder = Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        decoder.decode_out(&mut instruction);
        assert!(!instruction.is_invalid());
        instruction
    }

    #[test]
    fn pe64_stack_slots_follow_register_arguments() {
        let image = synthetic_image(BinaryFormat::Pe, Vec::new());
        let resolver = Resolver::default();
        let lifter = Lifter::new(&image, &resolver);

        // mov rax, [rbp+0x10] and mov rax, [rbp+0x18]
        let first = decode(&[0x48, 0x8b, 0x45, 0x10]);
        let second = decode(&[0x48, 0x8b, 0x45, 0x18]);
        assert!(matches!(lifter.memory_ref(&first), MemRef::Arg(4)));
        assert!(matches!(lifter.memory_ref(&second), MemRef::Arg(5)));
    }

    #[test]
    fn sysv_stack_slots_keep_their_six_register_base() {
        let image = synthetic_image(BinaryFormat::Elf, Vec::new());
        let resolver = Resolver::default();
        let lifter = Lifter::new(&image, &resolver);
        let instruction = decode(&[0x48, 0x8b, 0x45, 0x10]);
        assert!(matches!(lifter.memory_ref(&instruction), MemRef::Arg(6)));
    }

    #[test]
    fn external_jump_is_not_lifted_as_a_call() {
        // jmp 0x2000 from 0x1000, outside the five-byte function range.
        let image = synthetic_image(BinaryFormat::Elf, vec![0xe9, 0xfb, 0x0f, 0, 0]);
        let resolver = Resolver::default();
        let span = FunctionSpan {
            start: 0x1000,
            end: 0x1005,
            name: "tail".to_owned(),
            raw_name: None,
            class: FunctionClass::User,
            is_entry: false,
        };
        let function = lift_function(&image, &span, &resolver);

        assert_eq!(function.call_targets, Vec::<String>::new());
        assert!(!function
            .statements
            .iter()
            .any(|statement| matches!(statement, Stmt::Return(Some(_)))));
        assert!(function.statements.iter().any(|statement| {
            matches!(statement, Stmt::Comment(text) if text.contains("outside function"))
        }));
    }
}
