"""Emit schoolbook product and Montgomery REDC with a register window.

Each multiplier preserves C. A row adds all low halves with one carry chain,
then all high halves shifted one limb with a second carry chain.

The product reads its second factor whole before it writes, and row i reads limb i of
the first factor before it stores limb i of the product: so the product may be written
over two adjacent factors (dst = a, b = dst + n limbs), as the U256 of zksync-os does
on two slots of the EVM stack.

    python3 gen_limb_product.py          writes limb_product.S
    python3 gen_limb_product.py --check  runs the written products on integers, with the
                                         product apart from its factors and over them
"""
import random
import re
import sys
from pathlib import Path
p_regs = "a3 a4 a5 a6 a7 t0".split()
window = "t1 t2 t3 t4 t5 t6 s0 s1".split()

def function(n, reduce):
    """Emit product(a,b) or in-place REDC(wide,p,inv) for exactly n limbs."""
    name = f"bp_limb_{'reduce' if reduce else 'product'}{n}"
    body = [f'.section .text.{name},"ax"',f'.global {name}',f'.hidden {name}',f'.type {name},@function',f'{name}:']
    def emit(instruction):
        body.append('    ' + instruction)

    r = window[:n + (2 if reduce else 1)]
    scratch, scalar = ("a7","t0") if n == 4 else ("s2","s3")
    regs = [x for x in (*r,scratch,scalar) if x.startswith("s")]
    frame = 16*((8*len(regs)+15)//16)
    if frame:
        emit(f'addi sp, sp, -{frame}')
    for i, reg in enumerate(regs):
        emit(f'sd {reg}, {8*i}(sp)')
    for j,p in enumerate(p_regs[:n]):
        emit(f'ld {p}, {8*j}({"a1" if reduce else "a2"})')
    if reduce:
        emit("li a1, 1")
        for j in range(n+1):
            emit(f'ld {r[j]}, {8*j}(a0)')
        emit(f'li {r[n+1]}, 0')
    def addcarry(dst, src, op, start=False):
        emit(f'.insn r 0x2b, 2, {int(not start)}, {dst}, {src}, {op}')
    for i in range(n):
        body.append(f'    // Row {i}')
        emit(f'mul {scalar}, {r[0]}, a2' if reduce else f'ld {scalar}, {8*i}(a1)')
        for j, p in enumerate(p_regs[:n]):
            if reduce and j == 0:
                # m*p[0] = -r[0] modulo 2^64. Its carry is r[0] >= 1.
                emit(f'.insn r 0x2b, 2, 2, zero, {r[0]}, a1')
                continue
            if not reduce and i==0:
                emit(f'mul {r[j]}, {scalar}, {p}')
                continue
            emit(f'mul {scratch}, {scalar}, {p}')
            addcarry(r[j],r[j],scratch,j==0)
        if reduce:
            addcarry(r[n],r[n],'zero')
            addcarry(r[n+1],r[n+1],'zero')
        elif i:
            addcarry(r[n],'zero','zero')
        for j,p in enumerate(p_regs[:n]):
            if not reduce and not i and j==n-1:
                emit(f'mulhu {scratch}, {scalar}, {p}')
                addcarry(r[n],'zero',scratch)
            else:
                emit(f'mulhu {scratch}, {scalar}, {p}')
                addcarry(r[j+1],r[j+1],scratch,j==0)
        if reduce:
            addcarry(r[n+1],r[n+1],'zero')
            if i+1<n:
                emit(f'ld {scratch}, {8*(n+i+1)}(a0)')
                addcarry(r[n+1],r[n+1],scratch,True)
                addcarry(r[0],'zero','zero')
        else:
            emit(f'sd {r[0]}, {8*i}(a0)')
        r=r[1:]+r[:1]
    for j,reg in enumerate(r[:n]):
        emit(f'sd {reg}, {8*(n+j)}(a0)')
    for i,reg in enumerate(regs):
        emit(f'ld {reg}, {8*i}(sp)')
    if frame:
        emit(f'addi sp, sp, {frame}')
    emit('ret')
    body.append(f'.size {name}, .-{name}')
    return '\n'.join(body)

def montgomery(n):
    """Integrated Montgomery multiplication with a rotating (n+1)-word accumulator.

    For a,b < 2p and 4p < B^n, B = 2^64, t starts at zero and stays
    below b+p. Thus t + a_i*b + m*p < B*(b+p) < B^(n+1). Dropping the
    cancelled word divides by B. The last t is below 2p since ab < pB^n.
    """
    name = f'bp_limb_montgomery{n}'
    body = [f'.section .text.{name},"ax"',f'.global {name}',f'.hidden {name}',f'.type {name},@function',f'{name}:']
    def emit(instruction):
        body.append('    ' + instruction)

    if n == 4:
        r = window[:5]
        b = "a5 a6 a7 a2".split()
        p = "s0 s1 s2 a3".split()
        saved = 4
    else:
        assert n == 6
        r = "t1 t2 t3 t4 t5 s8 s9".split()
        b = "a5 a6 a7 s4 s5 a2".split()
        p = "s0 s1 s2 s6 s7 a3".split()
        saved = 10
    emit(f'addi sp, sp, -{8*saved}')
    for i in range(saved):
        emit(f'sd s{i}, {8*i}(sp)')
    for j in range(n):
        emit(f'ld {b[j]}, {8*j}(a2)')
        emit(f'ld {p[j]}, {8*j}(a3)')
    emit('li s3, 1')

    def add(j, operand, first=False, clear=False):
        src = 'zero' if clear else r[j]
        emit(f'.insn r 0x2b, 2, {int(not first)}, {r[j]}, {src}, {operand}')

    for i in range(n):
        emit(f'ld t0, {8*i}(a1)')
        for j in range(n):
            if i == 0:
                emit(f'mul {r[j]}, t0, {b[j]}')
            else:
                emit(f'mul t6, t0, {b[j]}')
                add(j, 't6', first=j == 0)
        if i:
            add(n, 'zero', clear=True)
        for j in range(n):
            emit(f'mulhu t6, t0, {b[j]}')
            add(j+1, 't6', first=j == 0, clear=i == 0 and j == n - 1)
        emit(f'mul t0, {r[0]}, a4')
        # m*p[0] cancels r[0]. The carry is one iff r[0] is nonzero.
        emit(f'.insn r 0x2b, 2, 2, zero, {r[0]}, s3')
        for j in range(1, n):
            emit(f'mul t6, t0, {p[j]}')
            add(j, 't6')
        add(n, 'zero')
        for j in range(n):
            emit(f'mulhu t6, t0, {p[j]}')
            add(j+1, 't6', first=j == 0)
        r = r[1:] + r[:1]
    for i in range(n):
        emit(f'sd {r[i]}, {8*i}(a0)')
    for i in range(saved):
        emit(f'ld s{i}, {8*i}(sp)')
    emit(f'addi sp, sp, {8*saved}')
    emit('ret')
    body.append(f'.size {name}, .-{name}')
    return '\n'.join(body)



def square6():
    """Compute the 12 limbs of a six-limb square with a three-word column sum."""
    name = 'bp_limb_square6'
    body = [f'.section .text.{name},"ax"', f'.global {name}', f'.hidden {name}',
            f'.type {name},@function', f'{name}:']

    def emit(instruction):
        body.append('    ' + instruction)

    def add(dst, lhs, rhs, carry=False):
        emit(f'.insn r 0x2b, 2, {int(carry)}, {dst}, {lhs}, {rhs}')

    limbs = 'a2 a3 a4 a5 a6 a7'.split()
    acc = 't0 t1 t2'.split()
    for i, limb in enumerate(limbs):
        emit(f'ld {limb}, {8*i}(a1)')
    # The upper limb is below 2^63, so double it once for all cross-products.
    add('a1', limbs[-1], limbs[-1])
    for limb in acc:
        emit(f'li {limb}, 0')
    for column in range(11):
        body.append(f'    // Column {column}')
        for i in range(max(0, column - 5), column // 2 + 1):
            j = column - i
            fast_double = i < j == 5
            rhs = 'a1' if fast_double else limbs[j]
            emit(f'mul t3, {limbs[i]}, {rhs}')
            emit(f'mulhu t4, {limbs[i]}, {rhs}')
            high = 'zero'
            if i != j and not fast_double:
                add('t3', 't3', 't3')
                add('t4', 't4', 't4', carry=True)
                add('t5', 'zero', 'zero', carry=True)
                high = 't5'
            add(acc[0], acc[0], 't3')
            add(acc[1], acc[1], 't4', carry=True)
            add(acc[2], acc[2], high, carry=True)
        emit(f'sd {acc[0]}, {8*column}(a0)')
        emit(f'li {acc[0]}, 0')
        acc = acc[1:] + acc[:1]
    emit(f'sd {acc[0]}, 88(a0)')
    emit('ret')
    body.append(f'.size {name}, .-{name}')
    return '\n'.join(body)


def run_product(text, n, a, b, in_place, modulus=None, *, square=False):
    """Executes bp_limb_product{n} of the written file on a memory of 64-bit words"""
    name = f'bp_limb_product{n}' if modulus is None else f'bp_limb_montgomery{n}'
    if square:
        name = 'bp_limb_square6'
    body = re.search(rf'^{name}:\n(.*?)^\.size', text, re.S | re.M).group(1)
    mask = (1 << 64) - 1
    memory = {}
    dst = 0x1000
    a_at, b_at = (dst, dst + 8 * n) if in_place else (0x2000, 0x3000)
    for i in range(n):
        memory[a_at + 8 * i] = a >> (64 * i) & mask
        memory[b_at + 8 * i] = b >> (64 * i) & mask
    callee_saved = {f's{i}': 0xDEAD0000 + i for i in range(12)}
    registers = {'zero': 0, 'sp': 0x8000, 'a0': dst, 'a1': a_at, 'a2': b_at, **callee_saved}
    if modulus is not None:
        registers.update(a3=0x4000, a4=pow(-modulus, -1, 1 << 64))
        for i in range(n):
            memory[0x4000 + 8*i] = modulus >> (64*i) & mask
    flag = None
    returned = False

    def address(operand):
        offset, base = re.fullmatch(r'(-?\d+)\((\w+)\)', operand).groups()
        return registers[base] + int(offset)

    for line in body.splitlines():
        line = line.split('//')[0].strip()
        if not line:
            continue
        assert not returned, 'an instruction after ret'
        mnemonic, _, rest = line.partition(' ')
        fields = [field.strip() for field in rest.split(',')] if rest else []
        if mnemonic == 'ret':
            returned = True
            continue
        if mnemonic == 'li':
            value = int(fields[1])
        elif mnemonic == 'ld':
            value = memory[address(fields[1])]
        elif mnemonic == 'sd':
            memory[address(fields[1])] = registers[fields[0]]
            continue
        elif mnemonic == 'addi':
            value = registers[fields[1]] + int(fields[2])
        elif mnemonic in ('mul', 'mulhu'):
            wide = registers[fields[1]] * registers[fields[2]]
            value = wide if mnemonic == 'mul' else wide >> 64
        else:
            assert mnemonic == '.insn' and fields[:2] == ['r 0x2b', '2'], line
            function = int(fields[2])
            if function == 2:
                assert fields[3] == 'zero'
                flag = int(registers[fields[4]] >= registers[fields[5]])
                continue
            assert function in (0, 1), line
            fields = fields[3:]
            if function == 1:
                assert flag is not None, 'ADDC before any ADDS'
            value = registers[fields[1]] + registers[fields[2]] + (flag if function == 1 else 0)
            flag = value >> 64
        assert fields[0] != 'zero'
        registers[fields[0]] = value & mask
    assert returned and registers['sp'] == 0x8000
    assert all(registers[name] == value for name, value in callee_saved.items()), 'a saved register is not restored'
    return sum(memory[dst + 8 * i] << (64 * i) for i in range(2 * n if modulus is None else n))


def check():
    path = Path(__file__).with_name('limb_product.S')
    text = path.read_text()
    assert text == render(), 'limb_product.S is not what this generator writes'
    random.seed(0xB1B)
    for n, prime in (
        (4, 21888242871839275222246405745257275088696311157297823662689037894645226208583),
        (6, 4002409555221667393417789825735904156556882819939007885332058136124031650490837864442687629129015664037894272559787),
    ):
        R = 1 << (64*n)
        for p in (prime, (R >> 2) - 1, (R >> 7) + 1):
            edges = [0, 1, p-1, p, p+1, 2*p-1, (1 << 64)-1, R >> 64]
            cases = [(a, b) for a in edges for b in edges]
            cases += [(random.randrange(2*p), random.randrange(2*p)) for _ in range(3000)]
            inverse = pow(R, -1, p)
            for a,b in cases:
                t = run_product(text, n, a, b, False, p)
                assert t < 2*p and t % p == a*b*inverse % p, (p, a, b, t)
            print(f'bp_limb_montgomery{n}: {len(cases)} cases, p = {p}')
    square_bound = 1 << 383
    edges = [0, 1, (1 << 64)-1, 1 << 64, square_bound-2, square_bound-1]
    cases = edges + [random.randrange(square_bound) for _ in range(3000)]
    for a in cases:
        assert run_product(text, 6, a, 0, False, square=True) == a*a, hex(a)
    print(f'bp_limb_square6: {len(cases)} cases')
    for n in (4, 6):
        top = (1 << (64 * n)) - 1
        edges = [0, 1, top, top - 1, 1 << (64 * n - 1), (1 << 64) - 1, top ^ ((1 << 64) - 1)]
        cases = [(a, b) for a in edges for b in edges]
        cases += [(random.getrandbits(64 * n), random.getrandbits(64 * n)) for _ in range(20_000)]
        for a, b in cases:
            for in_place in (False, True):
                assert run_product(text, n, a, b, in_place) == a * b, (n, hex(a), hex(b), in_place)
        print(f'bp_limb_product{n}: {len(cases)} cases, apart from the factors and over them')


def render():
    return ('// Generated by gen_limb_product.py.\n.option push\n.option arch, +zmmul\n'+
        '\n\n'.join(function(n, reduce) for n in (4,6) for reduce in (False,True))+'\n\n'+montgomery(4)+'\n\n'+montgomery(6)+'\n\n'+square6()+'\n.option pop\n')


if __name__=='__main__':
    if sys.argv[1:] == ['--check']:
        check()
    else:
        Path(__file__).with_name('limb_product.S').write_text(render())
