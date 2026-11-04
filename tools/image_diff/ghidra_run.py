"""Static check W3 "ghidra" (docs/image_diff/ghidra.md): run Ghidra headless on both images and export the analyses.

    python tools/image_diff/ghidra_run.py analyze relink      # import + auto-analyse the snapshot's relink (~15 min)
    python tools/image_diff/ghidra_run.py analyze original    # the same for your plain image (~15 min)
    python tools/image_diff/ghidra_run.py export relink       # export each analysis (read-only, under a minute)
    python tools/image_diff/ghidra_run.py export original
    python tools/image_diff/ghidra_run.py export original_fnv # the A1.3 analysis (project fnv), from a copy of it

Both images are analysed from scratch in projects of their own under C:/fnv-toolchain/ghidra_relink ("relink",
"original"), with the same options (tools/image_diff/ghidra_prescript.java: Ghidra's defaults, "Decompiler Parameter
ID" off as in tools/ghidra/ConfigureAnalysis.java, and the compiler set to Visual Studio) and nothing from the decomp:
no map, no names, no PDB (the relink has no debug directory). The analysis tools/ghidra/analyze_image.ps1 made of the
original (C:/fnv-toolchain/ghidra, project "fnv") is not the reference here: the plain image keeps the Steam wrapper's
header (no Rich header, no Microsoft DOS stub), so Ghidra did not recognise Visual Studio output and skipped its
Microsoft analyzers (RTTI, vftables, exception handling), which the relink, with link.exe's header, gets. That project
is never opened here; `export original_fnv` copies it and exports the copy read-only, for the record.

Every export is made by the same post-script, tools/image_diff/ghidra_export.java, into
C:/fnv-toolchain/ghidra_relink/export/<which>/ (outside the repository: layout and names derived from the owner's
executable). Ghidra 12.1.4 and a JDK 21 are not on PATH: GHIDRA_HOME and JAVA_HOME default to the paths
tools/get_ghidra.ps1 installs to (%USERPROFILE%/ghidra_12.1.4_PUBLIC, %USERPROFILE%/jdk-21).
"""
import argparse
import os
import shutil
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# the toolchain root: FNV_TOOLCHAIN when set, else C:/fnv-toolchain (docs/rebuild.md, sections 3 and 8)
TOOLCHAIN = (os.environ.get('FNV_TOOLCHAIN') or 'C:/fnv-toolchain').replace('\\', '/').rstrip('/')
WORK = TOOLCHAIN + '/ghidra_relink'
IMAGES = {'relink': TOOLCHAIN + '/image_diff/snapshot/FalloutNV_relink.exe',
          'original': TOOLCHAIN + '/image/FalloutNV_1.4.0.525_plain.exe'}
PROJECTS = {'relink': (WORK, 'relink', 'FalloutNV_relink.exe'),
            'original': (WORK, 'original', 'FalloutNV_1.4.0.525_plain.exe'),
            'original_fnv': (os.path.join(WORK, 'original_fnv_copy'), 'fnv', 'FalloutNV_1.4.0.525_plain.exe')}
FNV_PROJECT = (TOOLCHAIN + '/ghidra', 'fnv')


def headless(args, log_name, heap):
    home = os.environ.get('GHIDRA_HOME') or os.path.expanduser('~/ghidra_12.1.4_PUBLIC')
    java = os.environ.get('JAVA_HOME') or os.path.expanduser('~/jdk-21')
    env = dict(os.environ, GHIDRA_HOME=home, JAVA_HOME=java, GHIDRA_HEADLESS_MAXMEM=heap,
               PATH=os.path.join(java, 'bin') + os.pathsep + os.environ.get('PATH', ''))
    bat = os.path.join(home, 'support', 'analyzeHeadless.bat')
    if not os.path.exists(bat):
        sys.exit('no analyzeHeadless.bat under %s (tools/get_ghidra.ps1 installs Ghidra)' % home)
    log = os.path.join(WORK, log_name)
    cmd = ['cmd', '/c', bat] + args + ['-log', log + '.log', '-scriptlog', log + '.script.log']
    print(' '.join(cmd), flush=True)
    t0 = time.time()
    with open(log + '.out.txt', 'w', encoding='utf-8') as out:
        code = subprocess.call(cmd, env=env, stdout=out, stderr=subprocess.STDOUT)
    print('analyzeHeadless exit %d after %.0f s; logs %s.*' % (code, time.time() - t0, log))
    return code


def analyze(a):
    """Two runs: the import, which only sets the compiler and the options, then the analysis. Headless Ghidra builds
    its list of analyzers (each asked whether it can analyse the program) before the pre-scripts of a run, so a
    compiler set in the run that analyses would come too late for the Microsoft analyzers."""
    project_dir, name, program = PROJECTS[a.which]
    os.makedirs(project_dir, exist_ok=True)
    if os.path.exists(os.path.join(project_dir, name + '.gpr')) and not a.force:
        sys.exit('%s/%s already holds the analysis (pass --force to import and analyse again)' % (project_dir, name))
    code = headless([project_dir, name, '-import', IMAGES[a.which], '-overwrite', '-noanalysis',
                     '-scriptPath', HERE, '-preScript', 'ghidra_prescript.java'], 'import_' + a.which, a.heap)
    if code:
        return code
    return headless([project_dir, name, '-process', program, '-scriptPath', HERE, '-preScript', 'ghidra_prescript.java',
                     '-analysisTimeoutPerFile', '7200', '-max-cpu', str(a.max_cpu)], 'analyze_' + a.which, a.heap)


def copy_fnv():
    """A fresh copy of the A1.3 project (read only here; the original project stays untouched)."""
    src_dir, name = FNV_PROJECT
    dst = PROJECTS['original_fnv'][0]
    if os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst)
    shutil.copy2(os.path.join(src_dir, name + '.gpr'), dst)
    shutil.copytree(os.path.join(src_dir, name + '.rep'), os.path.join(dst, name + '.rep'))


def export(a):
    if a.which == 'original_fnv':
        copy_fnv()
    project_dir, name, program = PROJECTS[a.which]
    out = os.path.join(WORK, 'export', a.which)
    if os.path.exists(out):
        shutil.rmtree(out, onerror=lambda fn, path, exc: (os.chmod(path, stat.S_IWRITE), fn(path)))
    os.makedirs(out)
    code = headless([project_dir, name, '-process', program, '-noanalysis', '-readOnly',
                     '-scriptPath', HERE, '-postScript', 'ghidra_export.java', out], 'export_' + a.which, a.heap)
    meta = os.path.join(out, 'meta.tsv')
    if os.path.exists(meta):
        print(open(meta, encoding='utf-8').read())
    publish(out)
    return code


def publish(folder):
    """The exports are read by the other image_diff workers: read-only files (cleared again before a rewrite)."""
    for f in os.listdir(folder):
        os.chmod(os.path.join(folder, f), stat.S_IREAD)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd')
    p = sub.add_parser('analyze')
    p.add_argument('which', choices=['relink', 'original'])
    p.add_argument('--force', action='store_true')
    p.add_argument('--max-cpu', type=int, default=8)
    p.add_argument('--heap', default='8G')
    p.set_defaults(func=analyze)
    p = sub.add_parser('export')
    p.add_argument('which', choices=sorted(PROJECTS))
    p.add_argument('--heap', default='8G')
    p.set_defaults(func=export)
    a = ap.parse_args()
    if not a.cmd:
        ap.error('analyze or export')
    sys.exit(a.func(a))


if __name__ == '__main__':
    main()
