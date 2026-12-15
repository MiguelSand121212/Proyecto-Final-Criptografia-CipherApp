package cripto.panel;

import cripto.biblioteca.BibliotecaCripto;
import cripto.biblioteca.Entrada;
import cripto.biblioteca.Paquete;
import cripto.biblioteca.Seleccion;
import cripto.flujo.Flujo;
import java.awt.image.BufferedImage;

/** El taller y la comparación muestran los canales cifrados en su posición original. */
record VistaCifrada(BufferedImage imagen, int bytes) {
    static VistaCifrada crear(BibliotecaCripto biblioteca, Entrada entrada, Seleccion seleccion, byte[] clave) {
        // Una operación separada genera su propio IV/nonce. RC4 carece de nonce.
        // En RSA la llave AES del archivo sólo se usa dentro de la biblioteca.
        byte[] llaveVista = clave == null || seleccion.flujo() == Flujo.RC4
                ? biblioteca.generarClave(seleccion) : clave;
        Entrada pixeles = new Entrada(entrada.formato(), entrada.bytes());
        return desdePixeles(biblioteca.cifrar(pixeles, seleccion, llaveVista));
    }

    static VistaCifrada desdePixeles(Paquete pixeles) {
        BufferedImage vista = Entrada.vista(pixeles.formato(), pixeles.criptograma(), true, 900);
        return new VistaCifrada(vista, pixeles.criptograma().length);
    }
}
