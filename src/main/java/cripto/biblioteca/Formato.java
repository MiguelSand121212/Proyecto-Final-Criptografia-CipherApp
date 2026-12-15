package cripto.biblioteca;

/** Los píxeles se guardan por filas, en orden RGB o RGBA de 8 bits por canal. */
public record Formato(String nombre, int ancho, int alto, int canales) {
    public static final int MAX_BYTES = 48 * 1024 * 1024;

    public Formato {
        if (nombre == null || nombre.isBlank() || nombre.length() > 255) {
            throw new IllegalArgumentException("El nombre de la entrada debe tener entre 1 y 255 caracteres.");
        }
        boolean texto = ancho == 0 && alto == 0 && canales == 0;
        if (!texto && (ancho < 1 || alto < 1 || (canales != 3 && canales != 4)
                || (long) ancho * alto > MAX_BYTES / canales)) {
            throw new IllegalArgumentException("Las dimensiones exceden el límite de 48 MiB de píxeles.");
        }
    }

    public boolean esImagen() { return canales != 0; }

    void validarLongitud(int longitud) {
        if (longitud < 0 || longitud > MAX_BYTES || (esImagen() && longitud != ancho * alto * canales)) {
            throw new IllegalArgumentException("La longitud de los datos no coincide con el formato.");
        }
    }
}
