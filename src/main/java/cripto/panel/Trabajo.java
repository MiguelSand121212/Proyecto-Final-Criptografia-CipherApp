package cripto.panel;

import javax.swing.*;
import java.awt.*;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

final class Trabajo {
    private static void capturar(Component c, Map<Component, Boolean> previos) {
        previos.put(c, c.isEnabled());
        if (c instanceof Container padre) for (Component hijo : padre.getComponents()) capturar(hijo, previos);
    }
    static <T> void iniciar(JPanel panel, JLabel estado, String mensaje, Callable<T> tarea, Consumer<T> listo) {
        var previos = new LinkedHashMap<Component, Boolean>();
        capturar(panel, previos);
        previos.keySet().forEach(c -> c.setEnabled(false));
        panel.setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
        estado.setEnabled(true);
        estado.setText(mensaje);
        new SwingWorker<T, Void>() {
            @Override protected T doInBackground() throws Exception { return tarea.call(); }
            @Override protected void done() {
                previos.forEach(Component::setEnabled);
                panel.setCursor(Cursor.getDefaultCursor());
                try { listo.accept(get()); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); estado.setText("Operación interrumpida."); }
                catch (ExecutionException e) { error(panel, estado, e.getCause()); }
                catch (RuntimeException e) { error(panel, estado, e); }
            }
        }.execute();
    }
    static void error(Component panel, JLabel estado, Throwable e) {
        String mensaje = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        estado.setText("Revisa los datos de la operación.");
        JOptionPane.showMessageDialog(panel, mensaje, "Cifra", JOptionPane.WARNING_MESSAGE);
    }
}
