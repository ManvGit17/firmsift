// FirmSift Phase 4: export functions, call edges, indirect call sites and address-taken
// functions of the program Ghidra just analysed, as one JSON line on stdout (ADR 0007).
//
// Runs as a headless post-script inside the sandbox. The line starts with "FIRMSIFT-JSON ";
// the host ignores everything else Ghidra prints and validates the JSON before use. ELF
// facts (DT_NEEDED, dynamic symbols, GOT range) come from FirmSift's own reader, not here.
//@category FirmSift

import java.io.Reader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.ExternalManager;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;

public class FirmSiftExport extends GhidraScript {

    static final String MARKER = "FIRMSIFT-JSON ";
    static final int MAX_REF_SOURCES = 32;

    private static String hex(Address a) {
        return "0x" + Long.toHexString(a.getOffset());
    }

    /** The import name behind a call target, if it is an external function or a thunk to one. */
    private static String importName(Function target) {
        Function f = target;
        if (f.isThunk() && f.getThunkedFunction(true) != null) {
            f = f.getThunkedFunction(true);
        }
        return f.isExternal() ? f.getName() : null;
    }

    @Override
    public void run() throws Exception {
        Program p = currentProgram;
        ReferenceManager refs = p.getReferenceManager();
        List<Address> seeds = readSeeds(this, p, getScriptArgs());
        TreeSet<Long> seeded = new TreeSet<>();
        int seedsMissing = 0;
        for (Address a : seeds) {
            if (getFunctionAt(a) != null) {
                seeded.add(a.getOffset());
            } else {
                seedsMissing++;
            }
        }
        JsonObject out = new JsonObject();
        out.addProperty("schema", 1);
        out.addProperty("path", p.getExecutablePath());
        out.addProperty("sha256", p.getExecutableSHA256());
        out.addProperty("language", p.getLanguageID().getIdAsString());
        out.addProperty("compiler", p.getCompilerSpec().getCompilerSpecID().getIdAsString());
        out.addProperty("image_base", hex(p.getImageBase()));

        JsonArray externals = new JsonArray();
        TreeSet<String> externalNames = new TreeSet<>();
        // Every external location, functions and data alike (stdout, __stack_chk_guard, a
        // function-pointer variable), so the host can compare them with all undefined
        // dynamic symbols.
        ExternalManager em = p.getExternalManager();
        for (String lib : em.getExternalLibraryNames()) {
            ExternalLocationIterator xi = em.getExternalLocations(lib);
            while (xi.hasNext()) {
                String n = xi.next().getLabel();
                if (n != null) {
                    externalNames.add(n);
                }
            }
        }
        externalNames.forEach(externals::add);
        out.add("externals", externals);

        JsonArray entries = new JsonArray();
        TreeSet<Long> entrySet = new TreeSet<>();
        p.getSymbolTable().getExternalEntryPointIterator().forEachRemaining(a -> entrySet.add(a.getOffset()));
        entrySet.forEach(a -> entries.add("0x" + Long.toHexString(a)));
        out.add("entry_points", entries);

        TreeMap<Long, JsonObject> functions = new TreeMap<>();
        TreeSet<String> edges = new TreeSet<>();
        long direct = 0, resolvedComputed = 0, unresolved = 0;

        Map<Long, TreeSet<Long>> wordRefs = pointerWords(p, seedDelta(p, getScriptArgs()));

        Register isa = p.getRegister("ISA_MODE");
        long mips16 = 0;

        FunctionIterator it = p.getFunctionManager().getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            JsonObject fo = new JsonObject();
            String entry = hex(f.getEntryPoint());
            fo.addProperty("entry", entry);
            BigInteger mode = isa == null ? null
                : p.getProgramContext().getValue(isa, f.getEntryPoint(), false);
            boolean m16 = mode != null && mode.signum() != 0;  // decoded as MIPS16e
            mips16 += m16 ? 1 : 0;
            fo.addProperty("mips16", m16);
            Symbol sym = f.getSymbol();
            boolean named = sym.getSource() != ghidra.program.model.symbol.SourceType.DEFAULT;
            fo.addProperty("name", named ? f.getName() : null);
            fo.addProperty("name_source", sym.getSource().toString());
            fo.addProperty("size", f.getBody().getNumAddresses());
            String thunkOf = null;
            if (f.isThunk()) {
                Function t = f.getThunkedFunction(true);
                if (t != null) {
                    thunkOf = t.isExternal() ? t.getName() : hex(t.getEntryPoint());
                }
            }
            fo.addProperty("thunk_of", thunkOf);
            fo.addProperty("seed", seeded.contains(f.getEntryPoint().getOffset()));

            JsonArray indirectSites = new JsonArray();
            InstructionIterator ins = p.getListing().getInstructions(f.getBody(), true);
            while (ins.hasNext()) {
                Instruction in = ins.next();
                FlowType ft = in.getFlowType();
                if (!ft.isCall() && !(ft.isJump() && ft.isComputed())) {
                    // Direct tail calls: an unconditional jump to another function's entry.
                    if (ft.isJump() && !ft.isConditional()) {
                        for (Reference r : in.getReferencesFrom()) {
                            Function t = getFunctionAt(r.getToAddress());
                            if (r.getReferenceType().isFlow() && t != null && !t.equals(f)) {
                                addEdge(edges, entry, t, "tail");
                                direct++;
                            }
                        }
                    }
                    continue;
                }
                boolean hit = false;
                for (Reference r : in.getReferencesFrom()) {
                    RefType rt = r.getReferenceType();
                    if (!rt.isCall() && !rt.isJump()) {
                        continue;
                    }
                    Function t = getFunctionAt(r.getToAddress());
                    if (t == null) {
                        t = p.getFunctionManager().getFunctionContaining(r.getToAddress());
                        if (t == null || !t.getEntryPoint().equals(r.getToAddress())) {
                            continue;
                        }
                    }
                    if (ft.isJump() && t.equals(f)) {
                        continue; // a computed jump inside the function (switch table)
                    }
                    addEdge(edges, entry, t, ft.isComputed() ? "computed" : "call");
                    hit = true;
                }
                if (hit) {
                    if (ft.isComputed()) {
                        resolvedComputed++;
                    } else {
                        direct++;
                    }
                } else if (ft.isCall()) {
                    indirectSites.add(hex(in.getAddress()));
                    unresolved++;
                }
                // An unresolved computed *jump* is usually a switch table, not a call.
            }
            fo.add("indirect_sites", indirectSites);

            // Non-call references to the entry: the function's address is taken somewhere
            // (a pointer table, a GOT slot, code that computes it). The host classifies them.
            // Aligned words in loaded memory that hold the entry (pointerWords) count too:
            // Ghidra creates no reference for most raw pointers in sstripped files, such as
            // busybox's applet table.
            TreeSet<Long> takenFrom = new TreeSet<>(
                wordRefs.getOrDefault(f.getEntryPoint().getOffset(), new TreeSet<>()));
            for (Reference r : refs.getReferencesTo(f.getEntryPoint())) {
                RefType rt = r.getReferenceType();
                if (rt.isCall() || (rt.isFlow() && !rt.isData())) {
                    continue;
                }
                if (r.getFromAddress().isExternalAddress() || r.getFromAddress().equals(f.getEntryPoint())) {
                    continue;
                }
                // References from blocks the loader doesn't map (the ELF header and symbol
                // table overlays) record exports, not code or data taking the address.
                MemoryBlock from = p.getMemory().getBlock(r.getFromAddress());
                if (from == null || !from.isLoaded()
                        || !r.getFromAddress().getAddressSpace().isLoadedMemorySpace()) {
                    continue;
                }
                // Unwind and debug tables point at every function; that isn't address-taking.
                if (unwindOrDebug(from.getName())) {
                    continue;
                }
                takenFrom.add(r.getFromAddress().getOffset());
            }
            fo.addProperty("address_refs", takenFrom.size());
            JsonArray sources = new JsonArray();
            for (Long a : takenFrom) {
                if (sources.size() >= MAX_REF_SOURCES) {
                    break;
                }
                sources.add("0x" + Long.toHexString(a));
            }
            fo.add("address_ref_sources", sources);
            functions.put(f.getEntryPoint().getOffset(), fo);
        }

        JsonArray fa = new JsonArray();
        functions.values().forEach(fa::add);
        out.add("functions", fa);
        JsonArray ea = new JsonArray();
        for (String e : edges) {
            String[] parts = e.split("\t");
            JsonArray edge = new JsonArray();
            edge.add(parts[0]);
            edge.add(parts[1]);
            edge.add(parts[2]);
            ea.add(edge);
        }
        out.add("edges", ea);
        JsonObject stats = new JsonObject();
        stats.addProperty("call_sites_direct", direct);
        stats.addProperty("call_sites_computed_resolved", resolvedComputed);
        stats.addProperty("call_sites_unresolved", unresolved);
        stats.addProperty("seeds", seeds.size());
        stats.addProperty("mips16_functions", mips16);
        stats.addProperty("seeds_without_function", seedsMissing);
        out.add("stats", stats);

        Gson gson = new GsonBuilder().disableHtmlEscaping().serializeNulls().create();
        System.out.println(MARKER + gson.toJson(out));
        System.out.flush();
    }

    private static boolean unwindOrDebug(String blockName) {
        return blockName.startsWith(".eh_frame") || blockName.equals(".gcc_except_table")
            || blockName.startsWith(".debug");
    }

    /**
     * Function entry -> addresses of aligned pointer-sized words in loaded, initialised memory
     * (outside instructions, unwind and debug tables) whose value is that entry. A word is
     * matched both as it is and shifted by the rebase delta, so a library Ghidra rebased is
     * covered whether or not its relocations were applied. Linkage words (dynamic symbols,
     * GOT) are found too; the host filters them by range. A coincidental match only makes a
     * function look address-taken, which is the safe side.
     */
    private Map<Long, TreeSet<Long>> pointerWords(Program p, long delta) {
        Map<Long, TreeSet<Long>> out = new HashMap<>();
        TreeSet<Long> entries = new TreeSet<>();
        p.getFunctionManager().getFunctions(true).forEach(f -> entries.add(f.getEntryPoint().getOffset()));
        Memory mem = p.getMemory();
        Listing listing = p.getListing();
        int size = p.getDefaultPointerSize();
        long mask = size >= 8 ? -1L : (1L << (8 * size)) - 1;
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized() || !b.isLoaded() || unwindOrDebug(b.getName())
                    || !b.getStart().getAddressSpace().isLoadedMemorySpace()) {
                continue;
            }
            long end = b.getEnd().getOffset();
            long o = (b.getStart().getOffset() + size - 1) / size * size;
            for (; o + size - 1 <= end && !monitor.isCancelled(); o += size) {
                Address at = b.getStart().getNewAddress(o);
                if (listing.getInstructionContaining(at) != null) {
                    continue;
                }
                long w;
                try {
                    w = size >= 8 ? mem.getLong(at) : mem.getInt(at) & mask;
                } catch (MemoryAccessException e) {
                    continue;
                }
                long hit = -1;
                for (long c : new long[] {w, (w + delta) & mask, w & ~1L, (w + delta) & mask & ~1L}) {
                    if (entries.contains(c)) { // bit 0 set: a MIPS16e function pointer
                        hit = c;
                        break;
                    }
                }
                if (hit != -1) {
                    out.computeIfAbsent(hit, k -> new TreeSet<>()).add(o);
                }
            }
        }
        return out;
    }

    /** Ghidra's image base minus the ELF load base from the seeds file (0 without one). */
    static long seedDelta(Program p, String[] args) throws Exception {
        JsonObject mine = seedEntry(p, args);
        return mine == null ? 0 : p.getImageBase().getOffset() - Long.decode(mine.get("load_base").getAsString());
    }

    static JsonObject seedEntry(Program p, String[] args) throws Exception {
        if (args.length == 0) {
            return null;
        }
        JsonObject all;
        try (Reader r = Files.newBufferedReader(Path.of(args[0]))) {
            all = JsonParser.parseReader(r).getAsJsonObject();
        }
        JsonElement mine = all.get(p.getExecutableSHA256());
        return mine != null && mine.isJsonObject() ? mine.getAsJsonObject() : null;
    }

    /**
     * The code pointers FirmSift's ELF reader found for this program (see FirmSiftSeed.java),
     * as Ghidra addresses. The seeds file is the script's one argument; none means no seeds.
     */
    static List<Address> readSeeds(GhidraScript s, Program p, String[] args) throws Exception {
        List<Address> out = new ArrayList<>();
        JsonObject seeds = seedEntry(p, args);
        if (seeds == null) {
            return out;
        }
        // Ghidra rebases images linked at 0, so shift ELF addresses by the difference.
        long delta = p.getImageBase().getOffset() - Long.decode(seeds.get("load_base").getAsString());
        for (JsonElement e : seeds.getAsJsonArray("code_pointers")) {
            out.add(s.toAddr((Long.decode(e.getAsString()) & ~1L) + delta));  // bit 0: MIPS16e
        }
        return out;
    }

    /** caller entry, then callee: a function entry address or "import:<name>", then the kind. */
    private void addEdge(TreeSet<String> edges, String caller, Function target, String kind) {
        String imp = importName(target);
        String callee = imp != null ? "import:" + imp : hex(target.getEntryPoint());
        edges.add(caller + "\t" + callee + "\t" + kind);
    }
}
