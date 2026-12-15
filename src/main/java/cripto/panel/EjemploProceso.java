package cripto.panel;

import cripto.biblioteca.*;
import cripto.biblioteca.RegistroProceso.Captura;
import cripto.biblioteca.RegistroProceso.Paso;
import java.util.List;
import java.security.*;

/** Una clave, un paquete y una ejecución diferida por sentido para cada selección del aula. */
final class EjemploProceso {
    static final String TEXTO = "HOLA";
    private final BibliotecaCripto biblioteca;
    private final byte[] clave;
    private final KeyPair rsa;
    final Captura<Paquete> cifrado;
    private Captura<Entrada> descifrado;

    EjemploProceso(BibliotecaCripto biblioteca, Seleccion seleccion) {
        rsa = null;
        this.biblioteca = biblioteca;
        clave = seleccion.dimensionHill() == 2 ? new byte[]{3,3,2,5} : biblioteca.generarClave(seleccion);
        cifrado = RegistroProceso.capturar(() -> biblioteca.cifrar(Entrada.texto(TEXTO),seleccion,clave));
    }
    EjemploProceso(BibliotecaCripto biblioteca, KeyPair par) {
        this.biblioteca = biblioteca;
        rsa = par;
        clave = null;
        cifrado = RegistroProceso.capturar(() -> {
            try { return biblioteca.cifrarRSA(Entrada.texto(TEXTO), rsa.getPublic()); }
            catch (GeneralSecurityException e) { throw new IllegalStateException("No se pudo preparar RSA.", e); }
        });
    }

    Captura<Entrada> descifrar() {
        if (descifrado == null) descifrado = RegistroProceso.capturar(() -> {
            if (rsa == null) return biblioteca.descifrar(cifrado.resultado(), clave);
            try { return biblioteca.descifrarRSA(cifrado.resultado(), rsa.getPrivate()); }
            catch (GeneralSecurityException e) { throw new IllegalStateException("No se pudo abrir el ejemplo RSA.", e); }
        });
        return descifrado;
    }
    List<Paso> pasos(boolean cifrar) { return cifrar ? cifrado.pasos() : descifrar().pasos(); }
    byte[] clave() { return clave.clone(); }
}
