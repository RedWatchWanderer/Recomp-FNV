// Headless pre-script for tools/ghidra/analyze_image.ps1: tune auto-analysis for the 12 MB .text of FalloutNV.exe.
//
// Everything that finds function boundaries, names CRT code (Function ID against the vsOlder_x86 database) and
// resolves switch tables stays on. "Decompiler Parameter ID" decompiles every function to recover parameter types:
// hours of work on 70k functions and nothing A1.3 needs, so it is switched off.
//
// The compiler is set to Visual Studio. Ghidra runs its Microsoft analyzers (RTTI and vftables, PE exception handling,
// the thread environment block) only on a program whose compiler is Visual Studio, which it recognises by the Rich
// header and the Microsoft DOS stub; the plain image keeps the Steam wrapper's header, so Ghidra's own detection says
// "unknown". Headless Ghidra chooses its analyzers before the pre-scripts of a run, so analyze_image.ps1 runs this
// script in an import-only run first (tools/ghidra/README.md). With the script argument `legacy` the compiler is
// left as Ghidra detected it (the A1.3 analysis, for comparison).
//@category FNV

import ghidra.app.script.GhidraScript;
import ghidra.app.util.opinion.PeLoader.CompilerOpinion.CompilerEnum;

public class ConfigureAnalysis extends GhidraScript {
	@Override
	public void run() throws Exception {
		setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false");
		String[] args = getScriptArgs();
		boolean legacy = args.length > 0 && args[0].equals("legacy");
		String before = currentProgram.getCompiler();
		String vs = CompilerEnum.VisualStudio.toString();
		if (!legacy && !vs.equals(before)) {
			currentProgram.setCompiler(vs);
		}
		println("ConfigureAnalysis: Decompiler Parameter ID off; compiler " + before + " -> " +
			currentProgram.getCompiler() + (legacy ? " (legacy: as detected)" : "") + "; defaults otherwise");
	}
}
