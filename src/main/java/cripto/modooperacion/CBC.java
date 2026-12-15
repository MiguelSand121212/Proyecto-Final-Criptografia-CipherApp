package cripto.modooperacion;

import cripto.biblioteca.RegistroProceso;
import cripto.cifradodescifrado.CifradorBloque;
import static cripto.biblioteca.RegistroProceso.hex;

/** CBC encadena cada bloque con el criptograma anterior. El primer registro es el IV. */
final class CBC {
    private CBC() {}

    static void procesar(boolean cifrar, CifradorBloque cifrador, byte[] entrada, byte[] salida, byte[] iv) {
        if (cifrar) {
            cifrarBloques(cifrador, entrada, salida, iv);
        } else {
            descifrarBloques(cifrador, entrada, salida, iv);
        }
    }

    private static void cifrarBloques(CifradorBloque cifrador, byte[] entrada, byte[] salida, byte[] iv) {
        int tamano = cifrador.bytesBloque();
        byte[] registro = iv.clone();
        RegistroProceso traza = RegistroProceso.actual();

        for (int inicio = 0; inicio < entrada.length; inicio += tamano) {
            if (traza != null) traza.bloque(inicio / tamano + 1);
            combinarConRegistro(entrada, salida, inicio, registro);
            String antes = traza == null ? null : hex(salida, inicio, tamano);
            cifrador.cifraBloque(salida, inicio, salida, inicio);
            if (traza != null) {
                traza.etapa("");
                traza.paso("cifrador.cifraBloque", "Cifrar bloque CBC",
                        "El cifrador transforma el bloque combinado. El resultado encadena el siguiente bloque.",
                        antes, hex(salida, inicio, tamano));
            }
            System.arraycopy(salida, inicio, registro, 0, tamano);
        }
    }

    private static void descifrarBloques(CifradorBloque cifrador, byte[] entrada, byte[] salida, byte[] iv) {
        int tamano = cifrador.bytesBloque();
        byte[] registro = iv.clone();
        RegistroProceso traza = RegistroProceso.actual();

        for (int inicio = 0; inicio < entrada.length; inicio += tamano) {
            if (traza != null) traza.bloque(inicio / tamano + 1);
            cifrador.descifraBloque(entrada, inicio, salida, inicio);
            if (traza != null) {
                traza.etapa("");
                traza.paso("cifrador.descifraBloque", "Descifrar bloque CBC",
                        "La primitiva devuelve el bloque intermedio que se combinará con el registro.",
                        hex(entrada, inicio, tamano), hex(salida, inicio, tamano));
            }
            combinarConRegistro(salida, salida, inicio, registro);
            System.arraycopy(entrada, inicio, registro, 0, tamano);
        }
    }

    private static void combinarConRegistro(byte[] entrada, byte[] salida, int inicio, byte[] registro) {
        RegistroProceso traza = RegistroProceso.actual();
        String operandos = traza == null ? null : hex(entrada, inicio, registro.length) + " ⊕ " + hex(registro);
        for (int i = 0; i < registro.length; i++) {
            salida[inicio + i] = (byte) (entrada[inicio + i] ^ registro[i]);
        }
        if (traza != null) traza.paso("salida[inicio + i] =", "XOR con el registro CBC",
                "El registro contiene el IV o el criptograma del bloque anterior.", operandos, hex(salida, inicio, registro.length));
    }
}
