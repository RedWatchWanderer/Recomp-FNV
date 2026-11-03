// Headless pre-script for tools/ghidra/analyze_image.ps1: tune auto-analysis for the 12 MB .text of FalloutNV.exe.
//
// Everything that finds function boundaries, names CRT code (Function ID against the vsOlder_x86 database) and
// resolves switch tables stays on. "Decompiler Parameter ID" decompiles every function to recover parameter types:
// hours of work on 70k functions and nothing A1.3 needs, so it is switched off.
//@category FNV

import ghidra.app.script.GhidraScript;

public class ConfigureAnalysis extends GhidraScript {
	@Override
	public void run() throws Exception {
		setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false");
		// The original was linked without /SAFESEH and the Steam wrapper's .bind section carries the header entry
		// point; nothing else needs changing. Function ID, Windows x86 PE RTTI, Demangler Microsoft, Non-Returning
		// Functions, Shared Return Calls, Decompiler Switch Analysis and the x86 function-start patterns are on by default.
		println("ConfigureAnalysis: Decompiler Parameter ID off; defaults otherwise");
	}
}
