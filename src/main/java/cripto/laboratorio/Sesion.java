package cripto.laboratorio;

import cripto.seguridad.*;
import cripto.cifradodescifrado.Algoritmo;
import cripto.cifradodescifrado.Hill;
import java.security.*;
import java.util.*;
import static cripto.laboratorio.Configuracion.*;
import static cripto.laboratorio.Trama.*;

/** Estado local de DH. Sólo los objetos Trama cruzan la red. */
public final class Sesion {
    public final Acuerdo acuerdo;
    public final String usuario;
    private final DiffieHellman intercambio;
    private final KeyPair identidad;
    private final byte[] aporte;
    private byte[] raiz;
    private String publicaB, rsaB;
    private volatile boolean activa;

    /** Conserva los materiales de un único extremo y valida cualquier aporte manual local. */
    private Sesion(Acuerdo acuerdo, String usuario, DiffieHellman intercambio, KeyPair identidad, String aporte) {
        this.acuerdo = acuerdo;
        this.usuario = usuario;
        this.intercambio = intercambio;
        this.identidad = identidad;
        var opciones = acuerdo.opciones();
        this.aporte = opciones.aporteManual() ? HexFormat.of().parseHex(aporte.strip()) : new byte[0];
        if (opciones.aporteManual()) {
            if (this.aporte.length != opciones.cifrador().bytesClave())
                throw new IllegalArgumentException("El aporte debe tener " + opciones.cifrador().bytesClave() + " bytes hexadecimales.");
            if (opciones.cifrador().algoritmo() == Algoritmo.HILL) Algoritmo.HILL.crear(this.aporte);
        }
    }
    /** Crea y opcionalmente firma la oferta. El exponente y el aporte nunca se serializan. */
    public static Sesion proponer(String usuario, String destino, Configuracion config, DiffieHellman dh,
                                  KeyPair identidad, String aporte) throws GeneralSecurityException {
        Acuerdo oferta = new Acuerdo(UUID.randomUUID().toString(), usuario, destino, config, dh.primo.toString(),
                dh.generador.toString(), dh.publica.toString(), base64(identidad.getPublic().getEncoded()), "");
        String prueba = config.usa(AUTENTICACION) ? base64(Firmas.firmar(oferta.transcripcion("", ""), identidad.getPrivate())) : "";
        Acuerdo firmado = new Acuerdo(oferta.id(), usuario, destino, config, oferta.primo(), oferta.generador(),
                oferta.publicaA(), oferta.rsaA(), prueba);
        return new Sesion(firmado, usuario, dh, identidad, aporte);
    }
    /** Valida la propuesta y calcula el extremo B usando su propio exponente privado. */
    public static Sesion aceptar(Acuerdo oferta, String privado, KeyPair identidad, String aporte) throws GeneralSecurityException {
        oferta.verificarPropuesta();
        DiffieHellman dh = new DiffieHellman(oferta.primo(), oferta.generador(), privado);
        Sesion sesion = new Sesion(oferta, oferta.destino(), dh, identidad, aporte);
        sesion.establecer(dh.publica.toString(), base64(identidad.getPublic().getEncoded()), oferta.publicaA());
        return sesion;
    }
    /** Combina la raíz HKDF con el aporte opcional que ambos escribieron fuera del canal. */
    private void establecer(String publica, String rsa, String remota) {
        publicaB = publica;
        rsaB = rsa;
        raiz = intercambio.establecer(DiffieHellman.numero(remota), acuerdo.transcripcion(publicaB, rsaB));
        if (aporte.length != 0) raiz = Integridad.SHA_256.autenticar(raiz, aporte);
    }
    /** Produce un comprobante distinto por extremo para impedir el reflejo de confirmaciones. */
    private String comprobante(String extremo) { return base64(derivar("confirmar/" + extremo)); }

    /** Devuelve sólo la parte pública, la firma opcional y la confirmación de B. */
    public Trama respuesta() throws GeneralSecurityException {
        String firma = acuerdo.opciones().usa(AUTENTICACION) ?
                base64(Firmas.firmar(acuerdo.transcripcion(publicaB, rsaB), identidad.getPrivate())) : "";
        return de("ACEPTAR", acuerdo.id(), publicaB, rsaB, firma, comprobante("B"));
    }
    /** El iniciador verifica la firma y que B obtuvo el mismo secreto antes de confirmar. */
    public Trama confirmar(Trama respuesta) throws GeneralSecurityException {
        if (!usuario.equals(acuerdo.origen()) || !acuerdo.id().equals(respuesta.campo(0))) throw new GeneralSecurityException("Respuesta ajena.");
        establecer(respuesta.campo(1), respuesta.campo(2), respuesta.campo(1));
        if (acuerdo.opciones().usa(AUTENTICACION) && !Firmas.verificar(acuerdo.transcripcion(publicaB, rsaB),
                decodificar(respuesta.campo(3)), publicaRemota())) throw new GeneralSecurityException("Firma DH del receptor inválida.");
        comprobar("B", respuesta.campo(4));
        return de("CONFIRMAR", acuerdo.id(), comprobante("A"));
    }
    /** El invitado comprueba al iniciador antes de activar la sala. */
    public void comprobar(String extremo, String valor) throws GeneralSecurityException {
        if (!MessageDigest.isEqual(decodificar(comprobante(extremo)), decodificar(valor)))
            throw new GeneralSecurityException("No coincide el secreto DH o el aporte manual. Repite el acuerdo.");
    }
    /** Deriva 32 bytes independientes para cada propósito o dirección de transmisión. */
    byte[] derivar(String uso) { return DiffieHellman.derivar(raiz, uso, 32); }

    /** Produce una clave por mensaje, incluso en RC4. En Hill busca determinante impar módulo 256. */
    public byte[] clave(String identificador) {
        var seleccion = acuerdo.opciones().cifrador();
        if (seleccion.algoritmo() == Algoritmo.HILL && aporte.length > 0) return aporte.clone();
        for (int intento = 0; ; intento++) {
            byte[] candidata = DiffieHellman.derivar(raiz, "cifrado/" + identificador + "/" + intento, seleccion.bytesClave());
            if (seleccion.algoritmo() != Algoritmo.HILL || Hill.esInvertible(candidata))
                return candidata;
        }
    }
    /** Firma únicamente en la instancia emisora. */
    byte[] firmar(byte[] datos) throws GeneralSecurityException {
        return acuerdo.opciones().firma().firmar(datos, identidad.getPrivate());
    }
    /** Importa la clave pública vinculada a la sesión del interlocutor. */
    public PublicKey publicaRemota() throws GeneralSecurityException { return Firmas.importarPublica(decodificar(rsaRemota())); }
    /** Identifica la clave pública de firma de la contraparte. */
    public String rsaRemota() { return usuario.equals(acuerdo.origen()) ? rsaB : acuerdo.rsaA(); }
    /** Expone B para el diagrama y la comprobación pública. */
    public String publicaB() { return publicaB; }
    /** Expone la clave pública de B para la evidencia de autoría. */
    public String rsaB() { return rsaB; }
    /** Mantiene una barrera de envío hasta que ambos extremos hayan confirmado. */
    void activar(boolean valor) { activa = valor; }
    /** Informa a la interfaz de si el acuerdo sigue vigente. */
    public boolean activa() { return activa; }
    /** Devuelve el contacto legítimo de la conversación privada. */
    public String contacto() { return acuerdo.otro(usuario); }
}
