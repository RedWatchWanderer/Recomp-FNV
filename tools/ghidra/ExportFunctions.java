// Headless post-script for tools/ghidra/analyze_image.ps1: export what Ghidra knows about the code of the current
// program to a JSON file that tools/out_of_scope.py reads.
//
// Written: the program's compiler and whether it was analysed, every function (entry, body size, min/max address,
// number of address ranges, name, namespace, calling convention, thunk target, whether Function ID named it), every
// non-function label inside executable memory, the memory blocks, the program's entry symbols, and a coalesced
// coverage map of the executable blocks: maximal runs of instructions, of defined data (with the data type) and of
// undefined bytes. The file describes layout and names only; it holds no bytes of the program. It is derived from the
// owner's executable all the same and stays under tools/out/ (gitignored).
//
// usage (headless):  -postScript ExportFunctions.java <output.json>
//@category FNV

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.util.GhidraProgramUtilities;

public class ExportFunctions extends GhidraScript {

	private static String q(String s) {
		if (s == null) {
			return "null";
		}
		StringBuilder b = new StringBuilder("\"");
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			if (c == '"' || c == '\\') {
				b.append('\\').append(c);
			}
			else if (c < 0x20) {
				b.append(String.format("\\u%04x", (int) c));
			}
			else {
				b.append(c);
			}
		}
		return b.append('"').toString();
	}

	private static String hex(Address a) {
		return String.format("\"0x%08x\"", a.getOffset());
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String out = args.length > 0 ? args[0] : "ghidra_functions.json";
		Listing listing = currentProgram.getListing();
		SymbolTable symbols = currentProgram.getSymbolTable();

		AddressSet executable = new AddressSet();
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (block.isExecute()) {
				executable.add(block.getStart(), block.getEnd());
			}
		}

		try (PrintWriter w = new PrintWriter(new BufferedWriter(new FileWriter(out), 1 << 20))) {
			w.print("{\"note\":\"Derived from the owner's own image by tools/ghidra/ExportFunctions.java (Ghidra "
				+ ghidra.framework.Application.getApplicationVersion() + "); layout and names only; gitignored.\",");
			w.print("\"program\":" + q(currentProgram.getName()) + ",");
			w.print("\"image_base\":" + hex(currentProgram.getImageBase()) + ",");
			w.print("\"language\":" + q(currentProgram.getLanguageID().getIdAsString()) + ",");
			w.print("\"compiler_spec\":" + q(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString()) + ",");
			// Provenance (2026-11-04): the compiler Ghidra analysed under ("visualstudio:unknown" once ConfigureAnalysis
			// has set it, "unknown" for the A1.3 analysis) and whether auto-analysis ever completed on the saved program
			// (an interrupted second run leaves it imported but unanalysed). analyze_image.ps1 checks both.
			w.print("\"compiler\":" + q(currentProgram.getCompiler()) + ",");
			w.print("\"analyzed\":" + GhidraProgramUtilities.isAnalyzed(currentProgram) + ",");
			println("ExportFunctions: compiler " + currentProgram.getCompiler() + ", analysed " +
				GhidraProgramUtilities.isAnalyzed(currentProgram));

			w.print("\"blocks\":[");
			boolean first = true;
			for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
				w.print(first ? "" : ",");
				first = false;
				w.print("{\"name\":" + q(block.getName()) + ",\"start\":" + hex(block.getStart()) + ",\"end\":"
					+ hex(block.getEnd()) + ",\"size\":" + block.getSize() + ",\"execute\":" + block.isExecute()
					+ ",\"write\":" + block.isWrite() + ",\"initialized\":" + block.isInitialized() + "}");
			}
			w.print("],");

			w.print("\"entry_points\":[");
			first = true;
			for (Address a : symbols.getExternalEntryPointIterator()) {
				w.print(first ? "" : ",");
				first = false;
				w.print(hex(a));
			}
			w.print("],");

			// Functions. Function ID leaves the plate comment "Library Function - ..." on what it names; record that
			// separately from the name so the Python side can tell FID names from Ghidra's FUN_ defaults.
			w.print("\"functions\":[");
			first = true;
			int count = 0;
			FunctionIterator functions = listing.getFunctions(true);
			while (functions.hasNext() && !monitor.isCancelled()) {
				Function f = functions.next();
				AddressSetView body = f.getBody();
				Function thunked = f.isThunk() ? f.getThunkedFunction(true) : null;
				String plate = listing.getComment(CodeUnit.PLATE_COMMENT, f.getEntryPoint());
				boolean fid = plate != null && plate.contains("Library Function");
				w.print(first ? "" : ",\n");
				first = false;
				w.print("{\"entry\":" + hex(f.getEntryPoint()) + ",\"size\":" + body.getNumAddresses() + ",\"min\":"
					+ hex(body.getMinAddress()) + ",\"max\":" + hex(body.getMaxAddress()) + ",\"ranges\":"
					+ body.getNumAddressRanges() + ",\"name\":" + q(f.getName()) + ",\"namespace\":"
					+ q(f.getParentNamespace().isGlobal() ? null : f.getParentNamespace().getName(true))
					+ ",\"convention\":" + q(f.getCallingConventionName()) + ",\"thunk\":" + f.isThunk()
					+ ",\"thunked\":" + q(thunked == null ? null : thunked.getName(true)) + ",\"external\":"
					+ f.isExternal() + ",\"fid\":" + fid + ",\"source\":" + q(f.getSymbol().getSource().toString())
					+ "}");
				count++;
			}
			w.print("],");
			println("ExportFunctions: " + count + " functions");

			// Labels that are not functions, inside executable memory (e.g. targets Ghidra saw referenced but never
			// turned into functions, or names from the PE loader).
			w.print("\"labels\":[");
			first = true;
			SymbolIterator labels = symbols.getSymbolIterator();
			while (labels.hasNext() && !monitor.isCancelled()) {
				Symbol s = labels.next();
				if (s.getSymbolType() != SymbolType.LABEL || !executable.contains(s.getAddress())) {
					continue;
				}
				w.print(first ? "" : ",\n");
				first = false;
				w.print("{\"address\":" + hex(s.getAddress()) + ",\"name\":" + q(s.getName()) + ",\"source\":"
					+ q(s.getSource().toString()) + "}");
			}
			w.print("],");

			// Coverage: coalesce consecutive code units of the same kind into ranges, within executable memory.
			w.print("\"coverage\":[");
			first = true;
			long runStart = -1, runEnd = -1;
			String runKind = null;
			int runs = 0;
			CodeUnitIterator units = listing.getCodeUnits(executable, true);
			while (units.hasNext() && !monitor.isCancelled()) {
				CodeUnit cu = units.next();
				String kind;
				if (cu instanceof Instruction) {
					kind = "code";
				}
				else if (cu instanceof Data && ((Data) cu).isDefined()) {
					kind = "data:" + ((Data) cu).getDataType().getName();
				}
				else {
					kind = "undefined";
				}
				long start = cu.getMinAddress().getOffset();
				long end = cu.getMaxAddress().getOffset() + 1;
				if (runKind != null && kind.equals(runKind) && start == runEnd) {
					runEnd = end;
					continue;
				}
				if (runKind != null) {
					w.print(first ? "" : ",\n");
					first = false;
					w.print("[\"0x" + Long.toHexString(runStart) + "\",\"0x" + Long.toHexString(runEnd) + "\"," + q(runKind) + "]");
					runs++;
				}
				runStart = start;
				runEnd = end;
				runKind = kind;
			}
			if (runKind != null) {
				w.print(first ? "" : ",\n");
				w.print("[\"0x" + Long.toHexString(runStart) + "\",\"0x" + Long.toHexString(runEnd) + "\"," + q(runKind) + "]");
				runs++;
			}
			w.print("]}\n");
			println("ExportFunctions: " + runs + " coverage runs; wrote " + out);
		}
	}
}
