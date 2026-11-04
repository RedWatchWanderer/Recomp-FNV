// Headless post-script of the static check W3 "ghidra" (docs/image_diff/ghidra.md; run by tools/image_diff/ghidra_run.py):
// export what Ghidra's own analysis found in the current program, so that tools/image_diff/ghidra_compare.py can set
// the original's analysis against the relink's through the link map. The same script runs on both programs, so the
// two exports differ only by what the analyses found.
//
// Written into the directory given as the first script argument, tab-separated, addresses as 8 hex digits. Layout,
// kinds and names only, no bytes of the program (a type descriptor's decorated class name is a name). Derived from the
// owner's executable all the same: the directory stays outside the repository.
//   meta.tsv       program, image base, Ghidra version, counts
//   blocks.tsv     memory blocks: name, start, end (exclusive), size, rwx, initialised
//   functions.tsv  every function: entry, body size, number of ranges, flags (T thunk, N no return), name, ranges
//   data.tsv       every defined data item (top level): address, length, data type, primary label
//   refs.tsv       every memory reference: from, to, type (c call, C computed call, j jump, J computed jump,
//                  r read, w write, x read+write, d address taken, else Ghidra's name), operand index, source
//                  (first letter of Ghidra's source type), kind of the source (i instruction, d data, u undefined),
//                  length of the source's code unit (the instruction, or the data item)
//   ext.tsv        every external reference (imports): from, library, name, type
//   relocs.tsv     every relocation the loader recorded (the image's base relocations): address, type
//   coverage.tsv   runs of code (c), defined data (d) and undefined bytes (u) in executable blocks
//   ptrs.tsv       every aligned dword of an initialised, non-executable block whose value lies in the image:
//                  address, value, what Ghidra has there (F function entry, I instruction, D data item start,
//                  d inside a data item, U nothing)
//   rtti_td.tsv    every TypeDescriptor Ghidra created: address, length, decorated name
//   rtti_col.tsv   every complete object locator Ghidra created: address, signature, offset, cd offset,
//                  descriptor, hierarchy
//   rtti_chd.tsv   every class hierarchy a locator names: address, attributes, number of bases, base class
//                  array, then per base "descriptor,contained bases,mdisp,pdisp,vdisp,attributes"
//   colptrs.tsv    every aligned dword of an initialised, non-executable block that points at a locator: the slot
//                  -1 of a vftable (Ghidra keeps one vftable per locator; this lists every candidate)
//   vftables.tsv   every vftable Ghidra labelled: address, slots in Ghidra's array, locator, namespace
//   bookmarks.tsv  analysis errors and warnings: type, category, address, comment
//
// usage (headless): -postScript ghidra_export.java <output directory>
//@category FNV

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Bookmark;
import ghidra.program.model.listing.BookmarkManager;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.reloc.Relocation;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class ghidra_export extends GhidraScript {

	private static String h(long v) {
		return String.format("%08x", v & 0xffffffffL);
	}

	private static String h(Address a) {
		return h(a.getOffset());
	}

	// names go into TSV: no tabs or line breaks
	private static String clean(String s) {
		if (s == null) {
			return "";
		}
		StringBuilder b = new StringBuilder(s.length());
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			b.append(c < 0x20 || c == 0x7f ? '?' : c);
		}
		return b.toString();
	}

	private static String rt(RefType t) {
		if (t.isCall()) {
			return t.isComputed() ? "C" : "c";
		}
		if (t.isJump()) {
			return t.isComputed() ? "J" : "j";
		}
		if (t.isRead() && t.isWrite()) {
			return "x";
		}
		if (t.isRead()) {
			return "r";
		}
		if (t.isWrite()) {
			return "w";
		}
		if (t == RefType.DATA) {
			return "d";
		}
		return t.getName();
	}

	private static PrintWriter open(File dir, String name) throws IOException {
		return new PrintWriter(new BufferedWriter(
			new OutputStreamWriter(new FileOutputStream(new File(dir, name)), "UTF-8"), 1 << 20));
	}

	private AddressSpace ram;
	private Memory mem;

	private Address at(long a) {
		return ram.getAddress(a & 0xffffffffL);
	}

	private long u32(long a) {
		try {
			return mem.getInt(at(a)) & 0xffffffffL;
		}
		catch (Exception e) {
			return -1;
		}
	}

	private String cstr(long a, int max) {
		StringBuilder b = new StringBuilder();
		for (int i = 0; i < max; i++) {
			byte c;
			try {
				c = mem.getByte(at(a + i));
			}
			catch (Exception e) {
				return null;
			}
			if (c == 0) {
				return b.toString();
			}
			b.append((char) (c & 0xff));
		}
		return b.toString();
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		File dir = new File(args.length > 0 ? args[0] : "ghidra_export");
		dir.mkdirs();
		Program p = currentProgram;
		Listing listing = p.getListing();
		SymbolTable st = p.getSymbolTable();
		ReferenceManager rm = p.getReferenceManager();
		FunctionManager fm = p.getFunctionManager();
		mem = p.getMemory();
		ram = p.getAddressFactory().getDefaultAddressSpace();

		// blocks; the executable and the initialised data ones of the default space
		AddressSet exec = new AddressSet();
		List<MemoryBlock> dataBlocks = new ArrayList<>();
		try (PrintWriter w = open(dir, "blocks.tsv")) {
			for (MemoryBlock b : mem.getBlocks()) {
				w.println(clean(b.getName()) + "\t" + h(b.getStart()) + "\t" + h(b.getEnd().getOffset() + 1) + "\t" +
					b.getSize() + "\t" + (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") +
					(b.isExecute() ? "x" : "-") + "\t" + (b.isInitialized() ? "init" : "uninit") + "\t" +
					b.getStart().getAddressSpace().getName());
				if (b.getStart().getAddressSpace() != ram) {
					continue;
				}
				if (b.isExecute()) {
					exec.add(b.getStart(), b.getEnd());
				}
				else if (b.isInitialized()) {
					dataBlocks.add(b);
				}
			}
		}

		// functions
		int nFunctions = 0;
		try (PrintWriter w = open(dir, "functions.tsv")) {
			FunctionIterator it = fm.getFunctions(true);
			while (it.hasNext()) {
				monitor.checkCancelled();
				Function f = it.next();
				AddressSetView body = f.getBody();
				StringBuilder ranges = new StringBuilder();
				for (AddressRange r : body) {
					ranges.append(ranges.length() > 0 ? ";" : "").append(h(r.getMinAddress())).append('-').append(
						h(r.getMaxAddress().getOffset() + 1));
				}
				w.println(h(f.getEntryPoint()) + "\t" + body.getNumAddresses() + "\t" + body.getNumAddressRanges() +
					"\t" + (f.isThunk() ? "T" : "-") + (f.hasNoReturn() ? "N" : "-") + "\t" + clean(f.getName(true)) +
					"\t" + ranges);
				nFunctions++;
			}
		}
		println("ghidra_export: " + nFunctions + " functions");

		// defined data; remember the RTTI records Ghidra created
		int nData = 0;
		List<Address> typeDescriptors = new ArrayList<>();
		List<Address> locators = new ArrayList<>();
		try (PrintWriter w = open(dir, "data.tsv")) {
			DataIterator it = listing.getDefinedData(true);
			while (it.hasNext()) {
				monitor.checkCancelled();
				Data d = it.next();
				Address a = d.getAddress();
				if (a.getAddressSpace() != ram) {
					continue;
				}
				String type = d.getDataType().getName();
				Symbol s = st.getPrimarySymbol(a);
				w.println(h(a) + "\t" + d.getLength() + "\t" + clean(type) + "\t" + (s == null ? "" : clean(s.getName(true))));
				nData++;
				if (type.contains("TypeDescriptor")) {
					typeDescriptors.add(a);
				}
				else if (type.contains("RTTICompleteObjectLocator")) {
					locators.add(a);
				}
			}
		}
		println("ghidra_export: " + nData + " data items");

		// references
		long nRefs = 0, nExt = 0;
		try (PrintWriter w = open(dir, "refs.tsv"); PrintWriter x = open(dir, "ext.tsv")) {
			AddressIterator sources = rm.getReferenceSourceIterator(mem, true);
			while (sources.hasNext()) {
				monitor.checkCancelled();
				Address from = sources.next();
				if (from.getAddressSpace() != ram) {
					continue;
				}
				Instruction ins = listing.getInstructionAt(from);
				Data holder = ins == null ? listing.getDefinedDataContaining(from) : null;
				char kind = ins != null ? 'i' : (holder != null ? 'd' : 'u');
				int length = ins != null ? ins.getLength() : (holder != null ? holder.getLength() : 0);
				for (Reference ref : rm.getReferencesFrom(from)) {
					if (ref.isExternalReference()) {
						ExternalLocation loc = ((ExternalReference) ref).getExternalLocation();
						x.println(h(from) + "\t" + clean(loc.getLibraryName()) + "\t" + clean(loc.getLabel()) + "\t" +
							rt(ref.getReferenceType()));
						nExt++;
						continue;
					}
					if (!ref.isMemoryReference() || ref.getToAddress().getAddressSpace() != ram) {
						continue;
					}
					w.println(h(from) + "\t" + h(ref.getToAddress()) + "\t" + rt(ref.getReferenceType()) + "\t" +
						ref.getOperandIndex() + "\t" + ref.getSource().toString().charAt(0) + "\t" + kind + "\t" + length);
					nRefs++;
				}
			}
		}
		println("ghidra_export: " + nRefs + " memory references, " + nExt + " external");

		// relocations (the PE loader records every base relocation)
		long nRelocs = 0;
		try (PrintWriter w = open(dir, "relocs.tsv")) {
			Iterator<Relocation> it = p.getRelocationTable().getRelocations();
			while (it.hasNext()) {
				Relocation r = it.next();
				if (r.getAddress().getAddressSpace() != ram) {
					continue;
				}
				w.println(h(r.getAddress()) + "\t" + r.getType());
				nRelocs++;
			}
		}

		// coverage of the executable blocks
		int nRuns = 0;
		try (PrintWriter w = open(dir, "coverage.tsv")) {
			long runStart = -1, runEnd = -1;
			String runKind = null;
			CodeUnitIterator units = listing.getCodeUnits(exec, true);
			while (units.hasNext()) {
				monitor.checkCancelled();
				CodeUnit cu = units.next();
				String kind = cu instanceof Instruction ? "c" : (cu instanceof Data && ((Data) cu).isDefined() ? "d" : "u");
				long start = cu.getMinAddress().getOffset(), end = cu.getMaxAddress().getOffset() + 1;
				if (kind.equals(runKind) && start == runEnd) {
					runEnd = end;
					continue;
				}
				if (runKind != null) {
					w.println(h(runStart) + "\t" + h(runEnd) + "\t" + runKind);
					nRuns++;
				}
				runStart = start;
				runEnd = end;
				runKind = kind;
			}
			if (runKind != null) {
				w.println(h(runStart) + "\t" + h(runEnd) + "\t" + runKind);
				nRuns++;
			}
		}

		// aligned dwords of the data blocks that point into the image; those that point at a locator
		Set<Long> locatorSet = new HashSet<>();
		for (Address a : locators) {
			locatorSet.add(a.getOffset());
		}
		AddressSet image = new AddressSet();
		for (MemoryBlock b : mem.getBlocks()) {
			if (b.getStart().getAddressSpace() == ram) {
				image.add(b.getStart(), b.getEnd());
			}
		}
		long imageLo = image.getMinAddress().getOffset(), imageHi = image.getMaxAddress().getOffset() + 1;
		long nPtrs = 0, nColPtrs = 0;
		try (PrintWriter w = open(dir, "ptrs.tsv"); PrintWriter c = open(dir, "colptrs.tsv")) {
			for (MemoryBlock b : dataBlocks) {
				monitor.checkCancelled();
				long start = b.getStart().getOffset();
				byte[] buf = new byte[(int) b.getSize()];
				int got = b.getBytes(b.getStart(), buf);
				for (int i = (int) ((4 - (start & 3)) & 3); i + 4 <= got; i += 4) {
					long v = (buf[i] & 0xffL) | ((buf[i + 1] & 0xffL) << 8) | ((buf[i + 2] & 0xffL) << 16) |
						((buf[i + 3] & 0xffL) << 24);
					if (v < imageLo || v >= imageHi || !image.contains(at(v))) {
						continue;
					}
					Address t = at(v);
					char k;
					if (fm.getFunctionAt(t) != null) {
						k = 'F';
					}
					else if (listing.getInstructionAt(t) != null) {
						k = 'I';
					}
					else if (listing.getDefinedDataAt(t) != null) {
						k = 'D';
					}
					else if (listing.getDefinedDataContaining(t) != null) {
						k = 'd';
					}
					else {
						k = 'U';
					}
					w.println(h(start + i) + "\t" + h(v) + "\t" + k);
					nPtrs++;
					if (locatorSet.contains(v)) {
						c.println(h(start + i) + "\t" + h(v));
						nColPtrs++;
					}
				}
			}
		}

		// RTTI: descriptors, locators and the hierarchies they name (read through the program's memory)
		try (PrintWriter w = open(dir, "rtti_td.tsv")) {
			for (Address a : typeDescriptors) {
				Data d = listing.getDataAt(a);
				String name = cstr(a.getOffset() + 8, 4096);
				w.println(h(a) + "\t" + (d == null ? 0 : d.getLength()) + "\t" + clean(name));
			}
		}
		Set<Long> hierarchies = new HashSet<>();
		try (PrintWriter w = open(dir, "rtti_col.tsv")) {
			for (Address a : locators) {
				long o = a.getOffset();
				long chd = u32(o + 16);
				w.println(h(o) + "\t" + u32(o) + "\t" + u32(o + 4) + "\t" + u32(o + 8) + "\t" + h(u32(o + 12)) + "\t" + h(chd));
				hierarchies.add(chd);
			}
		}
		try (PrintWriter w = open(dir, "rtti_chd.tsv")) {
			for (long chd : hierarchies) {
				long n = u32(chd + 8), bca = u32(chd + 12);
				StringBuilder bases = new StringBuilder();
				for (int i = 0; i < n && i < 1024 && bca >= 0; i++) {
					long bcd = u32(bca + 4L * i);
					bases.append("\t").append(h(bcd)).append(",").append(h(u32(bcd))).append(",").append(u32(bcd + 4))
							.append(",").append((int) u32(bcd + 8)).append(",").append((int) u32(bcd + 12)).append(",")
							.append((int) u32(bcd + 16)).append(",").append(u32(bcd + 20));
				}
				w.println(h(chd) + "\t" + u32(chd + 4) + "\t" + n + "\t" + h(bca) + bases);
			}
		}

		// the vftables Ghidra labelled
		int nVftables = 0;
		try (PrintWriter w = open(dir, "vftables.tsv")) {
			SymbolIterator it = st.getSymbols("vftable");
			while (it.hasNext()) {
				Symbol s = it.next();
				Address a = s.getAddress();
				if (a.getAddressSpace() != ram) {
					continue;
				}
				Data d = listing.getDataAt(a);
				int slots = d == null ? 0 : d.getLength() / 4;
				w.println(h(a) + "\t" + slots + "\t" + h(u32(a.getOffset() - 4)) + "\t" +
					clean(s.getParentNamespace().getName(true)));
				nVftables++;
			}
		}

		// what the analysis could not do
		int nMarks = 0;
		try (PrintWriter w = open(dir, "bookmarks.tsv")) {
			BookmarkManager bm = p.getBookmarkManager();
			for (String type : new String[] { "Error", "Warning" }) {
				Iterator<Bookmark> it = bm.getBookmarksIterator(type);
				while (it.hasNext()) {
					Bookmark b = it.next();
					w.println(type + "\t" + clean(b.getCategory()) + "\t" + h(b.getAddress()) + "\t" + clean(b.getComment()));
					nMarks++;
				}
			}
		}

		try (PrintWriter w = open(dir, "meta.tsv")) {
			w.println("program\t" + clean(p.getName()));
			w.println("image_base\t" + h(p.getImageBase()));
			w.println("ghidra\t" + ghidra.framework.Application.getApplicationVersion());
			w.println("functions\t" + nFunctions);
			w.println("data_items\t" + nData);
			w.println("memory_references\t" + nRefs);
			w.println("external_references\t" + nExt);
			w.println("relocations\t" + nRelocs);
			w.println("coverage_runs\t" + nRuns);
			w.println("pointers_in_data\t" + nPtrs);
			w.println("locator_pointers\t" + nColPtrs);
			w.println("type_descriptors\t" + typeDescriptors.size());
			w.println("locators\t" + locators.size());
			w.println("hierarchies\t" + hierarchies.size());
			w.println("vftables\t" + nVftables);
			w.println("bookmarks\t" + nMarks);
		}
		println("ghidra_export: " + nVftables + " vftables, " + locators.size() + " locators, " + typeDescriptors.size() +
			" type descriptors; wrote " + dir);
	}
}
