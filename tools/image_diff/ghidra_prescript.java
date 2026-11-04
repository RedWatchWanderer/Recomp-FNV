// Headless pre-script of the static check W3 "ghidra" (tools/image_diff/ghidra_run.py): the analysis options of
// tools/ghidra/ConfigureAnalysis.java ("Decompiler Parameter ID" off, defaults otherwise), and the compiler set to
// Visual Studio before analysis starts.
//
// Ghidra runs its Microsoft analyzers (RTTI and vftables, exception handling tables, ...) only on a PE it recognises
// as Visual Studio output, from the Rich header and the DOS stub. The plain image keeps the Steam wrapper's header
// ("VLV" where the DOS stub was, no Rich header), so the analysis of tools/ghidra/analyze_image.ps1 ran without them;
// the relink has link.exe's header and gets them. Setting the compiler on both makes the two analyses run the same
// analyzers.
//@category FNV

import ghidra.app.script.GhidraScript;
import ghidra.app.util.opinion.PeLoader.CompilerOpinion.CompilerEnum;

public class ghidra_prescript extends GhidraScript {
	@Override
	public void run() throws Exception {
		setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false");
		String before = currentProgram.getCompiler();
		String vs = CompilerEnum.VisualStudio.toString();
		if (!vs.equals(before)) {
			currentProgram.setCompiler(vs);
		}
		println("ghidra_prescript: compiler " + before + " -> " + currentProgram.getCompiler() +
			"; Decompiler Parameter ID off; defaults otherwise");
	}
}
