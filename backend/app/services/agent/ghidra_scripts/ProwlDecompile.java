// Prowl: decompile chosen functions of an analysed program (ghidra_headless.py).
// Usage (headless): -process -noanalysis -readOnly -postScript ProwlDecompile.java <output.json> <address>...
// An address inside a function gives that function; an address of data gives
// the functions that use it. Read-only: nothing is modified or executed.
//@category Prowl
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

import com.google.gson.Gson;

import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ProwlDecompile extends GhidraScript {
    private static final int SECONDS = 60;
    private static final int MAX_RELATED = 60;
    private static final int MAX_INSTRUCTIONS = 600;

    private static List<String> related(Set<Function> functions) {
        List<String> out = new ArrayList<>();
        for (Function f : functions) {
            if (out.size() >= MAX_RELATED) {
                break;
            }
            out.add(f.getName() + " @ " + f.getEntryPoint());
        }
        return out;
    }

    private Map<String, Object> describe(DecompInterface decompiler, String wanted) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("asked", wanted);
        Address at = toAddr(wanted);
        if (at == null || !currentProgram.getMemory().contains(at)) {
            row.put("error", "no such address in this program");
            return row;
        }
        Function f = getFunctionContaining(at);
        Set<Function> users = new LinkedHashSet<>();
        for (Reference r : getReferencesTo(at)) {
            Function user = getFunctionContaining(r.getFromAddress());
            if (user != null) {
                users.add(user);
            }
        }
        if (f == null) {
            row.put("error", "not inside a function");
            row.put("used_by", related(users));
            return row;
        }
        row.put("name", f.getName());
        row.put("address", f.getEntryPoint().toString());
        row.put("signature", f.getPrototypeString(true, false));
        row.put("callers", related(f.getCallingFunctions(monitor)));
        row.put("callees", related(f.getCalledFunctions(monitor)));
        DecompileResults result = decompiler.decompileFunction(f, SECONDS, monitor);
        if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
            row.put("c", result.getDecompiledFunction().getC());
        } else {
            row.put("error", "the decompiler gave up: "
                    + (result == null ? "" : result.getErrorMessage()));
        }
        List<String> listing = new ArrayList<>();
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext() && listing.size() < MAX_INSTRUCTIONS) {
            Instruction i = it.next();
            listing.add(i.getAddress() + "  " + i);
        }
        row.put("disassembly", listing);
        row.put("disassembly_cut", it.hasNext());
        return row;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        List<Map<String, Object>> rows = new ArrayList<>();
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.openProgram(currentProgram);
            for (int i = 1; i < args.length; i++) {
                rows.add(describe(decompiler, args[i]));
            }
        } finally {
            decompiler.dispose();
        }
        try (Writer w = new OutputStreamWriter(new FileOutputStream(args[0]), "UTF-8")) {
            new Gson().toJson(rows, w);
        }
    }
}
