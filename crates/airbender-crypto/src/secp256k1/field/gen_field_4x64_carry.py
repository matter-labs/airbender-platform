"""Emit the product and the square of the secp256k1 base field on the carry-flag instructions.

    python3 gen_field_4x64_carry.py          writes field_4x64_carry.rs
    python3 gen_field_4x64_carry.py --check  runs the written file's instructions on integers

Both routines are one block of instructions on registers, without a branch: the 512-bit product
in rows (the low halves of a row in one carry chain, the high halves one limb up in a second
one, as `gen_limb_product.py` has them), then the fold of its high half times `C = 2^256 mod p`
into the low half, and of what that carries past `2^256` into the lowest limb. The carry of that
last fold (at most 2, into the second limb) is returned apart: adding it can overflow, which
is the cold path of the caller.

`--check` reads the instructions and the operands back from the written file, so that it tests
the text that is compiled and not this generator's model of it.
"""
import random
import re
import sys
from pathlib import Path

OUTPUT = Path(__file__).with_name("field_4x64_carry.rs")
C = (1 << 32) + 977
P = (1 << 256) - C
MASK = (1 << 64) - 1


class Block:
    """The instructions of one routine over named registers"""

    def __init__(self):
        self.lines = []

    def mul(self, d, x, y):
        self.lines.append(f"mul {{{d}}}, {{{x}}}, {{{y}}}")

    def mulhu(self, d, x, y):
        self.lines.append(f"mulhu {{{d}}}, {{{x}}}, {{{y}}}")

    def chain(self, start, d, x, y):
        """ADDS (start) or ADDC: d = x + y (+ flag), flag = the carry"""
        operand = lambda r: "zero" if r == "zero" else f"{{{r}}}"
        self.lines.append(f".insn r 0x2b, 2, {0 if start else 1}, {operand(d)}, {operand(x)}, {operand(y)}")

    def fold(self, t, top):
        """t[0..4] + C t[4..8], and its carry past 2^256 times C into t[0]; the carry is in top"""
        for i in range(4):
            self.mul("s", t[4 + i], "c")
            self.chain(i == 0, t[i], t[i], "s")
        self.chain(False, top, "zero", "zero")
        for i in range(3):
            self.mulhu("s", t[4 + i], "c")
            self.chain(i == 0, t[1 + i], t[1 + i], "s")
        self.mulhu("s", t[7], "c")
        self.chain(False, top, top, "s")
        self.mul("s", top, "c")
        self.mulhu(top, top, "c")
        self.chain(True, t[0], t[0], "s")
        self.chain(False, top, top, "zero")


def product():
    """a b: the limbs 5, 6 and 7 of the product take the registers of a0, a1 and a2, each read for
    the last time in the row before the one that starts its limb, and the carry that of a3"""
    block = Block()
    t = ["t0", "t1", "t2", "t3", "t4", "a0", "a1", "a2"]
    a = ["a0", "a1", "a2", "a3"]
    b = ["b0", "b1", "b2", "b3"]
    for j in range(4):
        block.mul(t[j], a[0], b[j])
    for j in range(4):
        block.mulhu("s", a[0], b[j])
        if j < 3:
            block.chain(j == 0, t[j + 1], t[j + 1], "s")
        else:
            block.chain(False, t[4], "zero", "s")
    for i in range(1, 4):
        for j in range(4):
            block.mul("s", a[i], b[j])
            block.chain(j == 0, t[i + j], t[i + j], "s")
        block.chain(False, t[i + 4], "zero", "zero")
        for j in range(4):
            block.mulhu("s", a[i], b[j])
            block.chain(j == 0, t[i + j + 1], t[i + j + 1], "s")
    block.fold(t, "a3")
    operands = [
        "a0 = inout(reg) a[0] => _",
        "a1 = inout(reg) a[1] => _",
        "a2 = inout(reg) a[2] => _",
        "a3 = inout(reg) a[3] => carry",
        *(f"b{j} = in(reg) b[{j}]" for j in range(4)),
        *(f"t{j} = out(reg) r{j}" for j in range(4)),
        "t4 = out(reg) _",
        "s = out(reg) _",
        "c = in(reg) C",
    ]
    return block.lines, operands


def square():
    """a a: the six cross products once, doubled, then the four squares; the carry takes the
    register of a0"""
    block = Block()
    t = [f"t{j}" for j in range(8)]
    a = ["a0", "a1", "a2", "a3"]
    # a0 (a1, a2, a3) at the limbs 1 to 4
    for j in range(1, 4):
        block.mul(t[j], a[0], a[j])
    for j in range(1, 4):
        block.mulhu("s", a[0], a[j])
        if j < 3:
            block.chain(j == 1, t[j + 1], t[j + 1], "s")
        else:
            block.chain(False, t[4], "zero", "s")
    # a1 (a2, a3) at the limbs 3 to 5
    block.mul("s", a[1], a[2])
    block.chain(True, t[3], t[3], "s")
    block.mul("s", a[1], a[3])
    block.chain(False, t[4], t[4], "s")
    block.chain(False, t[5], "zero", "zero")
    block.mulhu("s", a[1], a[2])
    block.chain(True, t[4], t[4], "s")
    block.mulhu("s", a[1], a[3])
    block.chain(False, t[5], t[5], "s")
    # a2 a3 at the limbs 5 and 6
    block.mul("s", a[2], a[3])
    block.chain(True, t[5], t[5], "s")
    block.mulhu("s", a[2], a[3])
    block.chain(False, t[6], "zero", "s")
    # twice the cross products
    for j in range(1, 7):
        block.chain(j == 1, t[j], t[j], t[j])
    block.chain(False, t[7], "zero", "zero")
    # the squares: the lowest limb is not in the chain
    block.mul(t[0], a[0], a[0])
    block.mulhu("s", a[0], a[0])
    block.chain(True, t[1], t[1], "s")
    for i in range(1, 4):
        block.mul("s", a[i], a[i])
        block.chain(False, t[2 * i], t[2 * i], "s")
        block.mulhu("s", a[i], a[i])
        block.chain(False, t[2 * i + 1], t[2 * i + 1], "s")
    block.fold(t, "a0")
    operands = [
        "a0 = inout(reg) a[0] => carry",
        *(f"a{j} = in(reg) a[{j}]" for j in range(1, 4)),
        *(f"t{j} = out(reg) r{j}" for j in range(4)),
        *(f"t{j} = out(reg) _" for j in range(4, 8)),
        "s = out(reg) _",
        "c = in(reg) C",
    ]
    return block.lines, operands


HEADER = '''// Generated by gen_field_4x64_carry.py.

//! The product and the square of the base field on the carry-flag instructions of the RV64 machine
//! of Earthbender (`cfg(earthbender_carry_ops)`): one block of instructions on registers each, without
//! a branch. A limb product is `MUL` or `MULHU` and one `ADDC` of a chain along its row.
//!
//! Both return `(r, carry)` with the product congruent to `r + carry 2^64` modulo `p` and `carry`
//! at most 2, as `fold_wide` of the portable code does: the caller adds the carry, whose overflow
//! is its cold path. `gen_field_4x64_carry.py --check` runs these instructions on integers
//! against that definition.

use super::C;
'''

FUNCTION = '''
/// {doc}
#[inline(always)]
pub(super) fn {name}({arguments}) -> ([u64; 4], u64) {{
    let (r0, r1, r2, r3, carry): (u64, u64, u64, u64, u64);
    // SAFETY: registers only, no memory and no stack. Every chain starts with `ADDS`, which sets
    // the flag, and nothing between its instructions writes the flag (`MUL` and `MULHU` do not).
    // No register is read before it is written; an input's register is written only after the
    // last read of that input.
    unsafe {{
        core::arch::asm!(
{lines}
{operands}
            options(pure, nomem, nostack),
        );
    }}
    ([r0, r1, r2, r3], carry)
}}
'''


def render():
    text = HEADER
    for name, doc, arguments, (lines, operands) in (
        ("mul_folded", "`a b` folded below `2^256` up to the last carry", "a: &[u64; 4], b: &[u64; 4]", product()),
        ("square_folded", "`a a` folded below `2^256` up to the last carry", "a: &[u64; 4]", square()),
    ):
        text += FUNCTION.format(
            doc=doc,
            name=name,
            arguments=arguments,
            lines="\n".join(f'            "{line}",' for line in lines),
            operands="\n".join(f"            {operand}," for operand in operands),
        )
    return text


def parse(text):
    """The routines of the written file: name -> (instructions, operands)"""
    routines = {}
    for match in re.finditer(r"pub\(super\) fn (\w+)\(.*?asm!\((.*?)options\(", text, re.S):
        instructions, operands = [], []
        for line in match.group(2).splitlines():
            line = line.strip().rstrip(",")
            if line.startswith('"'):
                instructions.append(line.strip('"'))
            elif line:
                operands.append(line)
        routines[match.group(1)] = (instructions, operands)
    return routines


def run(instructions, operands, values):
    """Executes a routine; `values` maps the Rust expressions of its inputs to integers. Returns
    the outputs by their Rust names and the number of instructions"""
    registers, outputs, read_only = {}, {}, set()
    for operand in operands:
        name, kind, rest = re.fullmatch(r"(\w+) = (inout|in|out)\(reg\) (.*)", operand).groups()
        if kind == "out":
            outputs[name] = rest
        elif kind == "in":
            registers[name] = values[rest]
            read_only.add(name)
        else:
            source, target = rest.split(" => ")
            registers[name] = values[source]
            outputs[name] = target
    flag = None

    def read(operand):
        if operand == "zero":
            return 0
        name = operand.strip("{}")
        assert name in registers, f"{name} is read before it is written"
        return registers[name]

    def write(operand, value):
        name = operand.strip("{}")
        assert operand != "zero" and name not in read_only, f"{operand} is written"
        assert name in outputs, f"{name} is not an output"
        registers[name] = value & MASK

    for instruction in instructions:
        mnemonic, rest = instruction.split(" ", 1)
        fields = [field.strip() for field in rest.split(",")]
        if mnemonic in ("mul", "mulhu"):
            d, x, y = fields
            wide = read(x) * read(y)
            write(d, wide if mnemonic == "mul" else wide >> 64)
        else:
            assert mnemonic == ".insn" and fields[:2] == ["r 0x2b", "2"], instruction
            function, (d, x, y) = int(fields[2]), fields[3:]
            assert function in (0, 1), instruction
            if function == 1:
                assert flag is not None, "ADDC before any ADDS"
            total = read(x) + read(y) + (flag if function == 1 else 0)
            write(d, total)
            flag = total >> 64
    return {target: registers[name] for name, target in outputs.items() if target != "_"}, len(instructions)


def limbs(value):
    return [value >> (64 * i) & MASK for i in range(4)]


def check():
    routines = parse(OUTPUT.read_text())
    assert OUTPUT.read_text() == render(), "field_4x64_carry.rs is not what this generator writes"
    random.seed(0x5EC9)
    edges = [0, 1, 2, C - 1, C, C + 1, P - 1, P, P + 1, (1 << 256) - 1, (1 << 256) - 2, 1 << 255, MASK, MASK << 64, MASK << 192, (1 << 256) - (1 << 64), (1 << 192) - 1]

    def operand():
        choice = random.randrange(4)
        if choice == 0:
            return random.choice(edges)
        if choice == 1:
            # limbs at their edges, so that the carries run through the chains
            return sum(random.choice((0, 1, MASK, MASK - 1, random.getrandbits(64))) << (64 * i) for i in range(4))
        return random.getrandbits(256)

    def one(name, a, b):
        values = {f"a[{i}]": limb for i, limb in enumerate(limbs(a))} | {"C": C}
        if name == "mul_folded":
            values |= {f"b[{i}]": limb for i, limb in enumerate(limbs(b))}
        out, count = run(*routines[name], values)
        r = sum(out[f"r{i}"] << (64 * i) for i in range(4))
        # the definition: low + C high = top 2^256 + r', r' + C top = carry 2^64 at limb 0 ... as
        # the portable `fold_wide` computes it, limb for limb
        product = a * b
        folded = (product & ((1 << 256) - 1)) + C * (product >> 256)
        top, rest = folded >> 256, folded & ((1 << 256) - 1)
        lowest = (rest & MASK) + top * C
        expected = (rest & ~MASK) | (lowest & MASK)
        assert (r, out["carry"]) == (expected, lowest >> 64), (name, hex(a), hex(b))
        assert out["carry"] <= 2 and (r + (out["carry"] << 64)) % P == product % P
        return count

    counts = {}
    cases = [(a, b) for a in edges for b in edges] + [(operand(), operand()) for _ in range(200_000)]
    for a, b in cases:
        counts["mul_folded"] = one("mul_folded", a, b)
        counts["square_folded"] = one("square_folded", a, a)
    print(f"{len(cases)} cases: " + ", ".join(f"{name} {count} instructions" for name, count in counts.items()))


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    else:
        OUTPUT.write_text(render())
