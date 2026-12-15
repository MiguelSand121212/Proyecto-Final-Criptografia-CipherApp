package cripto.biblioteca;

import cripto.cifradodescifrado.RSA;
import cripto.cifradodescifrado.Algoritmo;
import cripto.modooperacion.Modo;
import cripto.seguridad.Integridad;
import java.io.IOException;
import java.security.*;

/** Punto de entrada local para Swing u otras aplicaciones Java. */
public final class BibliotecaCripto {
    private final SecureRandom random;

    public BibliotecaCripto() {
        this(new SecureRandom());
    }

    BibliotecaCripto(SecureRandom random) {
        this.random = random;
    }

    public byte[] generarClave(Seleccion seleccion) { return seleccion.generarClave(random); }

    /** Transforma los bytes de una conversación. La integridad se evalúa aparte según los pilares. */
    public byte[] transformar(boolean cifrar, Seleccion seleccion, byte[] datos, byte[] clave,
                              byte[] vector, long contador) {
        validarClave(seleccion, clave);
        return seleccion.aplicar(cifrar, datos, clave, vector, contador);
    }

    public Paquete cifrar(Entrada entrada, Seleccion seleccion, byte[] clave) {
        return cifrarContenido(entrada, seleccion, clave, new byte[0]);
    }

    public Paquete cifrarRSA(Entrada entrada, PublicKey publica) throws GeneralSecurityException {
        Seleccion contenido = Seleccion.bloques(Algoritmo.AES_256, Modo.CBC);
        byte[] sesion = generarClave(contenido);
        if (entrada.formato().esImagen() && entrada.archivo() == null)
            throw new IllegalArgumentException("RSA requiere los bytes del archivo de imagen original.");
        return cifrarContenido(entrada, contenido, sesion, RSA.envolver(sesion, publica));
    }

    private Paquete cifrarContenido(Entrada entrada, Seleccion seleccion, byte[] clave, byte[] llaveEnvuelta) {
        validarClave(seleccion, clave);
        byte[] datos = entrada.contenido();
        Paquete.Archivo archivo = entrada.archivo() != null || llaveEnvuelta.length > 0
                ? new Paquete.Archivo(Integridad.SHA_256.resumir(datos), llaveEnvuelta) : null;
        byte[] iv = new byte[seleccion.bytesIv()];
        random.nextBytes(iv);
        var registro = RegistroProceso.actual();
        if (registro != null && iv.length > 0) registro.paso("random.nextBytes(iv)", "Generar IV o nonce",
                "El mismo vector se conserva en el paquete para el descifrado.", seleccion + " · " + iv.length + " bytes", RegistroProceso.hex(iv));
        byte[] cifrado = seleccion.aplicar(true, datos, clave, iv);
        Paquete resultado = Paquete.crearAutenticado(seleccion, entrada, iv, cifrado, clave, archivo);
        if (registro != null) registro.paso("Paquete resultado =", "Paquete cifrado",
                "El paquete reúne el criptograma, sus parámetros y la etiqueta HMAC.", RegistroProceso.hex(datos), RegistroProceso.hex(cifrado));
        return resultado;
    }

    public Entrada descifrar(Paquete paquete, byte[] clave) {
        if (paquete.esRSA()) throw new IllegalArgumentException("Usa la llave privada RSA para abrir este paquete.");
        return descifrarContenido(paquete, clave);
    }

    public Entrada descifrarRSA(Paquete paquete, PrivateKey privada) throws GeneralSecurityException {
        if (!paquete.esRSA()) throw new IllegalArgumentException("El paquete requiere su llave simétrica.");
        byte[] sesion = RSA.recuperar(paquete.archivo().llaveEnvuelta(), privada);
        return descifrarContenido(paquete, sesion);
    }

    private Entrada descifrarContenido(Paquete paquete, byte[] clave) {
        validarClave(paquete.seleccion(), clave);
        byte[] calculada = paquete.autenticar(clave);
        boolean integra = MessageDigest.isEqual(paquete.etiqueta(), calculada);
        var registro = RegistroProceso.actual();
        if (registro != null) registro.paso("boolean integra =", "Verificar el paquete",
                "Se compara la etiqueta guardada con el HMAC calculado antes de descifrar.",
                RegistroProceso.hex(paquete.etiqueta()) + " / " + RegistroProceso.hex(calculada), Boolean.toString(integra));
        if (!integra)
            throw new IllegalArgumentException("La clave no corresponde al paquete o el archivo fue modificado.");
        byte[] claro = paquete.seleccion().aplicar(false, paquete.criptograma(), clave, paquete.iv());
        if (claro.length != paquete.longitudOriginal()) throw new IllegalArgumentException("La longitud recuperada es incorrecta.");
        if (registro != null) registro.bloque(0);
        if (paquete.archivo() != null) {
            byte[] huella = Integridad.SHA_256.resumir(claro);
            byte[] esperada = paquete.archivo().sha256();
            boolean coincide = MessageDigest.isEqual(esperada, huella);
            if (registro != null) registro.paso("boolean coincide = MessageDigest.isEqual", "Verificar SHA-256",
                    "Se comparan la huella del original y la de los bytes recuperados.",
                    RegistroProceso.hex(esperada) + " / " + RegistroProceso.hex(huella), Boolean.toString(coincide));
            if (!coincide)
                throw new IllegalArgumentException("El SHA-256 recuperado difiere del original.");
            if (paquete.formato().esImagen()) {
                try {
                    Entrada imagen = Entrada.desdeArchivo(paquete.formato().nombre(), claro);
                    if (!imagen.formato().equals(paquete.formato())) throw new IOException("Dimensiones o canales distintos.");
                    if (registro != null) registro.paso("return imagen;", "Imagen recuperada",
                            "El archivo conserva sus bytes y se decodifica para mostrar sus píxeles.",
                            RegistroProceso.hex(paquete.criptograma()), RegistroProceso.hex(claro));
                    return imagen;
                } catch (IOException e) { throw new IllegalArgumentException("Imagen recuperada inválida.", e); }
            }
        }
        if (registro != null) registro.paso("return new Entrada", "Entrada recuperada",
                "Se recuperan los bytes con el formato original.", RegistroProceso.hex(paquete.criptograma()), RegistroProceso.hex(claro));
        return new Entrada(paquete.formato(), claro);
    }

    private static void validarClave(Seleccion seleccion, byte[] clave) {
        if (clave == null || clave.length != seleccion.bytesClave())
            throw new IllegalArgumentException("La clave de " + seleccion.metodo() + " debe contener " + seleccion.bytesClave() + " bytes.");
    }
}
