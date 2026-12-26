// Prowl: export program info, functions, imports, exports and defined strings
// as one JSON document for the agent's ghidra summary (ghidra_headless.py).
// Usage (headless): -postScript ProwlExport.java <output.json>
// Read-only: it never modifies or executes the program.
//@category Prowl
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.util.DefinedDataIterator;

import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.util.LinkedHashSet;
import java.util.Set;

public class ProwlExport extends GhidraScript {
    private static final int MAX_FUNCTIONS = 60000;
    private static final int MAX_IMPORTS = 5000;
    private static final int MAX_EXPORTS = 2000;
    private static final int MAX_STRINGS = 40000;
    private static final int MAX_STRING_CHARS = 300;
    private static final int MAX_CALLED_IMPORTS = 60;
    private static final int MAX_STRING_USERS = 5;

    private static String esc(String value) {
        if (value == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(value.length() + 8);
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20 || (c >= 0xd800 && c <= 0xdfff)) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }

    private static void str(StringBuilder sb, String key, String value) {
        sb.append('"').append(key).append("\":\"").append(esc(value)).append('"');
    }

    private static void names(StringBuilder sb, String key, Set<String> values) {
        sb.append(",\"").append(key).append("\":[");
        int n = 0;
        for (String v : values) {
            sb.append(n++ > 0 ? ",\"" : "\"").append(esc(v)).append('"');
        }
        sb.append(']');
    }

    /** Calls whose target is only known at run time. */
    private int indirectCalls(Function f) {
        int n = 0;
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction i = it.next();
            FlowType flow = i.getFlowType();
            if (flow.isCall() && flow.isComputed() && i.getReferencesFrom().length == 0) {
                n++;
            }
        }
        return n;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String output = args.length > 0 ? args[0] : "prowl_ghidra.json";
        Program program = currentProgram;
        SymbolTable symbols = program.getSymbolTable();
        StringBuilder sb = new StringBuilder(1 << 20);

        sb.append("{\"program\":{");
        str(sb, "name", program.getName()); sb.append(',');
        str(sb, "language", program.getLanguageID().toString()); sb.append(',');
        str(sb, "compiler", program.getCompilerSpec().getCompilerSpecID().toString()); sb.append(',');
        str(sb, "format", program.getExecutableFormat()); sb.append(',');
        str(sb, "image_base", program.getImageBase().toString());
        sb.append("},\"functions\":[");
        FunctionIterator functions = program.getFunctionManager().getFunctions(true);
        int written = 0;
        int total = 0;
        while (functions.hasNext()) {
            if (monitor.isCancelled()) {
                break;
            }
            Function f = functions.next();
            total++;
            if (written >= MAX_FUNCTIONS) {
                continue;
            }
            if (written++ > 0) {
                sb.append(',');
            }
            sb.append('{');
            str(sb, "name", f.getName()); sb.append(',');
            str(sb, "address", f.getEntryPoint().toString());
            sb.append(",\"size\":").append(f.getBody().getNumAddresses());
            sb.append(",\"thunk\":").append(f.isThunk());
            sb.append(",\"external\":").append(f.isExternal());
            Set<Function> called = f.getCalledFunctions(monitor);
            sb.append(",\"calls\":").append(called.size());
            Set<String> imported = new LinkedHashSet<>();
            for (Function c : called) {
                if ((c.isThunk() || c.isExternal()) && imported.size() < MAX_CALLED_IMPORTS) {
                    imported.add(c.getName());
                }
            }
            names(sb, "imports_called", imported);
            sb.append(",\"indirect_calls\":").append(f.isExternal() ? 0 : indirectCalls(f));
            sb.append('}');
        }
        sb.append("],\"function_count\":").append(total);

        sb.append(",\"imports\":[");
        SymbolIterator externals = symbols.getExternalSymbols();
        written = 0;
        while (externals.hasNext() && written < MAX_IMPORTS) {
            Symbol s = externals.next();
            if (written++ > 0) {
                sb.append(',');
            }
            sb.append('{');
            str(sb, "name", s.getName()); sb.append(',');
            str(sb, "library", s.getParentNamespace() == null ? "" : s.getParentNamespace().getName());
            sb.append('}');
        }

        sb.append("],\"exports\":[");
        AddressIterator entries = symbols.getExternalEntryPointIterator();
        written = 0;
        while (entries.hasNext() && written < MAX_EXPORTS) {
            Address a = entries.next();
            Symbol s = symbols.getPrimarySymbol(a);
            if (written++ > 0) {
                sb.append(',');
            }
            sb.append('{');
            str(sb, "name", s == null ? "" : s.getName()); sb.append(',');
            str(sb, "address", a.toString());
            sb.append('}');
        }

        sb.append("],\"strings\":[");
        written = 0;
        for (Data d : DefinedDataIterator.definedStrings(program)) {
            if (written >= MAX_STRINGS || monitor.isCancelled()) {
                break;
            }
            Object value = d.getValue();
            if (value == null) {
                continue;
            }
            String text = value.toString();
            if (text.length() < 4) {
                continue;
            }
            if (text.length() > MAX_STRING_CHARS) {
                text = text.substring(0, MAX_STRING_CHARS);
            }
            if (written++ > 0) {
                sb.append(',');
            }
            sb.append('{');
            str(sb, "address", d.getAddress().toString()); sb.append(',');
            str(sb, "value", text);
            Set<String> users = new LinkedHashSet<>();
            for (Reference r : getReferencesTo(d.getAddress())) {
                Function user = getFunctionContaining(r.getFromAddress());
                if (user != null && users.size() < MAX_STRING_USERS) {
                    users.add(user.getEntryPoint().toString());
                }
            }
            names(sb, "used_by", users);
            sb.append('}');
        }
        sb.append("]}");

        try (Writer w = new OutputStreamWriter(new FileOutputStream(output), "UTF-8")) {
            w.write(sb.toString());
        }
    }
}
