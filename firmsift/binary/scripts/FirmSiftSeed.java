// FirmSift Phase 4: before auto-analysis, create functions at the code pointers FirmSift's
// own ELF reader found (ADR 0007).
//
// Without section headers (OpenWrt sstrips everything) Ghidra starts only from the ELF entry
// and the exported symbols, and misses code reached only through a pointer: in a PIE, main
// is handed to __libc_start_main from a GOT slot, so Ghidra never finds it. The reader lists
// the entry, init/fini, exported functions and local GOT words that point into executable
// memory; this pre-script makes each a function, so auto-analysis treats them like any other
// (including MIPS PIC's $t9-is-entry assumption that resolves GOT calls).
//
// An odd pointer is MIPS16e code (bit 0 selects the ISA; OpenWrt builds most packages with
// -mips16): the function starts at the even address, and Ghidra's ISA_MODE context register
// is set to 1 there before disassembling, or the code would be decoded as MIPS32 garbage.
//
// The seeds file is the script's one argument: {"<sha256>": {"load_base": "0x..",
// "code_pointers": ["0x..", ...]}} in ELF addresses. Ghidra may have rebased the image (a
// MIPS .so linked at 0 lands at 0x10000), so addresses are shifted by the difference.
//@category FirmSift

import java.io.Reader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;

public class FirmSiftSeed extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            return;
        }
        JsonObject all;
        try (Reader r = Files.newBufferedReader(Path.of(args[0]))) {
            all = JsonParser.parseReader(r).getAsJsonObject();
        }
        JsonElement mine = all.get(currentProgram.getExecutableSHA256());
        if (mine == null || !mine.isJsonObject()) {
            return;
        }
        JsonObject seeds = mine.getAsJsonObject();
        long delta = currentProgram.getImageBase().getOffset()
            - Long.decode(seeds.get("load_base").getAsString());
        Register isa = currentProgram.getRegister("ISA_MODE");
        for (JsonElement e : seeds.getAsJsonArray("code_pointers")) {
            long v = Long.decode(e.getAsString());
            Address a = toAddr((v & ~1L) + delta);
            MemoryBlock b = currentProgram.getMemory().getBlock(a);
            if (b == null || !b.isExecute() || getFunctionAt(a) != null) {
                continue; // the export reports seeds that did not become functions
            }
            if ((v & 1L) != 0) {
                if (isa == null || getInstructionContaining(a) != null) {
                    continue; // no MIPS16e in this language, or already decoded as MIPS32
                }
                currentProgram.getProgramContext().setValue(isa, a, a, BigInteger.ONE);
            }
            if (getInstructionAt(a) == null) {
                disassemble(a);
            }
            createFunction(a, null);
        }
    }
}
