package cripto.panel;

import cripto.biblioteca.RegistroProceso.Paso;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/** Resuelve el sitio observado dentro del método de la misma compilación. Números de línea desde uno. */
final class FuenteProceso {
    record Fragmento(String archivo, String metodo, int primera, int linea, int ultimaActiva, List<String> codigo) {}
    private final Map<String,List<String>> archivos = new HashMap<>();
    private record Sitio(String clase,int llamada,String ancla) {}
    private final Map<Sitio,Fragmento> sitios = new HashMap<>();

    Fragmento resolver(Paso paso) {
        var sitio = new Sitio(paso.clase(),paso.sitio(),paso.instruccion());
        return sitios.computeIfAbsent(sitio,ignorado -> localizar(paso));
    }
    private Fragmento localizar(Paso p) {
        List<String> lineas = archivos.computeIfAbsent(p.clase(),FuenteProceso::leer);
        String simple = p.clase().substring(p.clase().lastIndexOf('.')+1);
        String metodo = p.metodo().equals("<init>") ? simple : p.metodo();
        Pattern firma = Pattern.compile("^    (?=\\S).*?(?<![\\w.])" + Pattern.quote(metodo) + "\\s*\\(");
        int inicio = p.sitio()-1;
        while (inicio >= 0 && !firma.matcher(lineas.get(inicio)).find()) inicio--;
        int fin = p.sitio()-1;
        while (fin < lineas.size() && !lineas.get(fin).equals("    }")) fin++;
        if (inicio < 0 || fin >= lineas.size()) throw new IllegalStateException("Fuente incompatible con " + simple + "." + metodo);
        String[] limites = p.instruccion().split(" → ",2);
        int mejor = -1;
        for (int i=inicio; i<=fin; i++) {
            if (lineas.get(i).stripLeading().startsWith(limites[0]) &&
                    (mejor < 0 || limites.length == 1 && Math.abs(i+1-p.sitio()) < Math.abs(mejor+1-p.sitio()))) mejor=i;
        }
        if (mejor < 0) throw new IllegalStateException("Falta la instrucción en " + simple + "." + metodo + " · " + p.instruccion());
        int ultima = mejor;
        if (limites.length == 2) {
            while (ultima <= fin && !lineas.get(ultima).stripLeading().startsWith(limites[1])) ultima++;
            if (ultima > fin) throw new IllegalStateException("Falta el fin del bloque en " + simple + "." + metodo);
        }
        return new Fragmento(simple+".java",metodo,inicio+1,mejor+1,ultima+1,lineas.subList(inicio,fin+1));
    }
    private static List<String> leer(String clase) {
        String ruta = clase.replace('.','/') + ".java";
        try (InputStream archivo = FuenteProceso.class.getResourceAsStream("/fuentes/" + ruta)) {
            if (archivo == null) return Files.readAllLines(Path.of("src/main/java").resolve(ruta),StandardCharsets.UTF_8);
            return new BufferedReader(new InputStreamReader(archivo,StandardCharsets.UTF_8)).lines().toList();
        } catch (IOException error) { throw new UncheckedIOException("No se pudo leer " + ruta,error); }
    }
}
