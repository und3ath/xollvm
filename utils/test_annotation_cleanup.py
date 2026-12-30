#!/usr/bin/env python3
"""Check that -enable-obfuscation drops the obf: annotations it has consumed."""
import argparse
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--compiler', default='clang++')
p.add_argument('--plugin', required=True, type=Path)
a = p.parse_args()
plugin = str(a.plugin.resolve())
with tempfile.TemporaryDirectory(prefix='obf-annotations-') as d:
    root = Path(d)
    source = root/'input.cpp'
    source.write_text('''extern "C" {
__attribute__((always_inline, annotate("obf: substitution(loop=1)")))
static inline unsigned inlined_away(unsigned x) { return (x + 13U) ^ (x * 17U); }
__attribute__((noinline, annotate("obf: substitution(loop=1)"), annotate("other: keep")))
unsigned kept(unsigned x) { return inlined_away(x) + 19U; }
}''')
    def compile_ir(name, flags):
        out = root/name
        subprocess.run([a.compiler, '-O2', '-S', '-emit-llvm', str(source), '-o', str(out),
            '-Xclang', '-load', '-Xclang', plugin, '-fpass-plugin='+plugin,
            '-mllvm', '-obf-deterministic', '-mllvm', '-obf-seed=1', *flags], check=True)
        return out.read_text()

    # The hook is off: every annotation stays, as in a build without the plugin.
    ir = compile_ir('off.ll', [])
    assert 'c"obf: ' in ir and 'c"other: ' in ir, ir
    print('PASS off')

    # The hook is on: only the annotations it consumed go, and a function that
    # nothing calls any more goes with them.
    ir = compile_ir('on.ll', ['-mllvm', '-enable-obfuscation', '-mllvm', '-obf-verify'])
    assert 'c"other: ' in ir and '@llvm.global.annotations = ' in ir, ir
    assert 'c"obf: ' not in ir, ir
    assert '@inlined_away' not in ir, ir
    assert '@kept(' in ir, ir
    print('PASS on')
