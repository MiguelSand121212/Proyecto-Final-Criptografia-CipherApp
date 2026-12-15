package cripto.cifradodescifrado;

/** AES-256 prepara una llave de 32 bytes para el motor de bloques compartido. */
public final class AES256 extends MotorAES {
    public AES256(byte[] clave) {
        super(Algoritmo.AES_256, clave);
    }
}
