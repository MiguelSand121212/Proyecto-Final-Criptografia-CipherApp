package cripto.cifradodescifrado;

import cripto.biblioteca.RegistroProceso;
import java.util.Arrays;
import static cripto.biblioteca.RegistroProceso.bits64;

/** Triple DES con tres llaves de ocho bytes y la secuencia cifrar, descifrar, cifrar. */
public final class TripleDES implements CifradorBloque {
    private final DES primera, segunda, tercera;

    public TripleDES(byte[] clave) {
        Algoritmo.TRIPLE_DES.validarClave(clave);
        primera = new DES(Arrays.copyOfRange(clave, 0, 8));
        segunda = new DES(Arrays.copyOfRange(clave, 8, 16));
        tercera = new DES(Arrays.copyOfRange(clave, 16, 24));
    }

    @Override public int bytesBloque() { return 8; }

    @Override
    public void cifraBloque(byte[] entrada, int posEntrada, byte[] salida, int posSalida) {
        long bloque = DES.leer(entrada, posEntrada);
        bloque = aplicarEtapa(primera, bloque, true, 1, "Cifrar K1");
        bloque = aplicarEtapa(segunda, bloque, false, 2, "Descifrar K2");
        bloque = aplicarEtapa(tercera, bloque, true, 3, "Cifrar K3");
        DES.escribir(bloque, salida, posSalida);
    }

    @Override
    public void descifraBloque(byte[] entrada, int posEntrada, byte[] salida, int posSalida) {
        long bloque = DES.leer(entrada, posEntrada);
        bloque = aplicarEtapa(tercera, bloque, false, 1, "Descifrar K3");
        bloque = aplicarEtapa(segunda, bloque, true, 2, "Cifrar K2");
        bloque = aplicarEtapa(primera, bloque, false, 3, "Descifrar K1");
        DES.escribir(bloque, salida, posSalida);
    }

    private static long aplicarEtapa(DES motor, long bloque, boolean cifrar, int etapa, String nombre) {
        RegistroProceso traza = RegistroProceso.actual();
        if (traza != null) traza.etapa("3DES · etapa " + etapa);
        long resultado = motor.transformar(bloque, cifrar);
        if (traza != null) traza.paso("long resultado = motor.transformar", nombre,
                "Una etapa DES transforma los 64 bits del bloque.", bits64(bloque), bits64(resultado));
        return resultado;
    }
}
