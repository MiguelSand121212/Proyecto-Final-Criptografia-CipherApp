package cripto;

import cripto.biblioteca.BibliotecaCripto;
import cripto.panel.Ventana;
import javax.swing.SwingUtilities;
import java.nio.file.Path;

public final class Main {
    public static void main(String[] args) {
        Path resultados = Path.of("resultados").toAbsolutePath().normalize();
        BibliotecaCripto biblioteca = new BibliotecaCripto();
        SwingUtilities.invokeLater(() -> Ventana.abrir(biblioteca, resultados));
    }
}
