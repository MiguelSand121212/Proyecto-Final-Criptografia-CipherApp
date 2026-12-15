package cripto.panel;

import cripto.biblioteca.*;
import cripto.biblioteca.RegistroProceso.Paso;
import cripto.cifradodescifrado.Algoritmo;
import cripto.flujo.Flujo;
import cripto.modooperacion.Modo;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.stream.Stream;

/** Comprueba los recursos en los JAR, la equivalencia de operaciones y el índice real de Swing. */
public final class PruebasProceso {
    private static void exigir(boolean valor,String mensaje) { if (!valor) throw new AssertionError(mensaje); }
    public static void main(String[] args) throws Exception {
        var biblioteca = new BibliotecaCripto();
        var fuentes = new FuenteProceso();
        var selecciones = new ArrayList<Seleccion>();
        for (Modo modo : Modo.values()) {
            for (int n=2; n<=16; n++) selecciones.add(Seleccion.hill(n,modo));
            for (Algoritmo a : Algoritmo.values()) if (a!=Algoritmo.HILL) selecciones.add(Seleccion.bloques(a,modo));
        }
        for (Flujo f : Flujo.values()) selecciones.add(Seleccion.flujo(f));
        byte[] claro = EjemploProceso.TEXTO.getBytes(StandardCharsets.UTF_8);
        for (Seleccion s : selecciones) {
            var e = new EjemploProceso(biblioteca,s);
            Paquete paquete = e.cifrado.resultado();
            byte[] esperado = biblioteca.transformar(true,s,claro,e.clave(),paquete.iv(),1);
            exigir(Arrays.equals(esperado,paquete.criptograma()),"Cifrado diferente para "+s);
            exigir(Arrays.equals(e.descifrar().resultado().bytes(),biblioteca.descifrar(paquete,e.clave()).bytes()),"Descifrado diferente para "+s);
            exigir(Arrays.equals(claro,e.descifrar().resultado().bytes()),"Texto recuperado "+s);
            for (boolean cifrar : new boolean[]{true,false}) {
                List<Paso> pasos = e.pasos(cifrar);
                exigir(pasos == e.pasos(cifrar),"Se volvió a calcular "+s);
                exigir(pasos.get(pasos.size()-1).salida().equals(RegistroProceso.hex(cifrar ? esperado : claro)),"Salida visual "+s);
                for (Paso p : pasos) {
                    var f=fuentes.resolver(p);
                    exigir(f.codigo().get(f.linea()-f.primera()).stripLeading().startsWith(p.instruccion().split(" → ",2)[0]),p.toString());
                    exigir(PruebasProceso.class.getResource("/fuentes/"+p.clase().replace('.','/')+".java")!=null,"Fuente fuera del JAR "+p.clase());
                }
                if (s.algoritmo()==Algoritmo.DES || s.algoritmo()==Algoritmo.TRIPLE_DES) {
                    int etapas = s.algoritmo()==Algoritmo.DES ? 1 : 3;
                    exigir(pasos.stream().filter(p->p.nodo().equals("Ronda Feistel")).count()==16L*etapas,"Rondas DES "+s);
                }
                if (s.algoritmo()!=null && s.algoritmo().name().startsWith("AES")) {
                    if (s.modo() == Modo.CBC || s.modo() == Modo.CFB) {
                        boolean usaCifrado = cifrar || s.modo() == Modo.CFB;
                        String llamada = usaCifrado ? "cifrador.cifraBloque" : "cifrador.descifraBloque";
                        exigir(pasos.stream().anyMatch(p -> p.clase().equals("cripto.modooperacion." + s.modo())
                                && p.instruccion().equals(llamada)), "Llamada local de " + s);
                    }
                    int rondas=s.bytesClave()/4+6;
                    exigir(pasos.stream().filter(p->p.nodo().equals("AddRoundKey")).count()==rondas+1,"Rondas AES "+s);
                    String sustitucion=cifrar || s.modo()==Modo.CFB ? "SubBytes" : "InvSubBytes";
                    exigir(pasos.stream().filter(p->p.nodo().equals(sustitucion)).count()==rondas,"Sentido AES "+s);
                }
            }
        }
        verificarRondaConocida(biblioteca);
        exigir(RegistroProceso.actual()==null,"Quedó captura activa");
        probarVista(biblioteca,args);
        System.out.println("Proceso OK · "+selecciones.size()+" selecciones, ambos sentidos, fuentes empaquetadas, navegación y temporizador.");
    }
    private static void verificarRondaConocida(BibliotecaCripto biblioteca) {
        var hex=HexFormat.of();
        var aes=RegistroProceso.capturar(()->biblioteca.transformar(true,Seleccion.bloques(Algoritmo.AES_128,Modo.ECB),
                hex.parseHex("00112233445566778899aabbccddeeff"),hex.parseHex("000102030405060708090a0b0c0d0e0f"),new byte[0],1));
        exigir(aes.pasos().stream().anyMatch(p->p.bloque()==1 && p.ronda()==1 && p.nodo().equals("SubBytes")
                && p.entrada().replace(" ","").equals("00102030405060708090a0b0c0d0e0f0")
                && p.salida().replace(" ","").equals("63cab7040953d051cd60e0e7ba70e18c")),"Estado interno AES");
        var des=RegistroProceso.capturar(()->biblioteca.transformar(true,Seleccion.bloques(Algoritmo.DES,Modo.ECB),
                hex.parseHex("0123456789abcdef"),hex.parseHex("133457799bbcdff1"),new byte[0],1));
        exigir(des.pasos().stream().anyMatch(p->p.bloque()==1 && p.ronda()==1 && p.nodo().equals("Ronda Feistel")
                && p.salida().equals("L f0aaf0aa · R ef4a6544")),"Primera ronda de DES");
    }
    private static Stream<Component> componentes(Component c) {
        if (c instanceof CellRendererPane) return Stream.empty();
        if (!(c instanceof Container contenedor)) return Stream.of(c);
        return Stream.concat(Stream.of(c),Arrays.stream(contenedor.getComponents()).flatMap(PruebasProceso::componentes));
    }
    private static AbstractButton boton(Container p,String nombre) {
        return componentes(p).filter(AbstractButton.class::isInstance).map(AbstractButton.class::cast)
                .filter(b->nombre.equals(b.getText())).findFirst().orElseThrow();
    }
    private static <T> T edt(Callable<T> tarea) throws Exception {
        FutureTask<T> f=new FutureTask<>(tarea); SwingUtilities.invokeAndWait(f); return f.get();
    }
    private static List<String> leerVista(PanelProceso panel) {
        return componentes(panel).filter(c->c instanceof JLabel || c instanceof JTextArea)
                .map(c->c instanceof JLabel l ? String.valueOf(l.getText()) : ((JTextArea)c).getText()).toList();
    }
    private static JComboBox<?> selector(PanelProceso panel,String nombre) {
        return componentes(panel).filter(JComboBox.class::isInstance).map(JComboBox.class::cast)
                .filter(c->nombre.equals(c.getAccessibleContext().getAccessibleName())).findFirst().orElseThrow();
    }
    private static void probarVista(BibliotecaCripto biblioteca,String[] args) throws Exception {
        JPanel raiz=edt(()->Ventana.contenido(biblioteca,Path.of(".")));
        PanelProceso panel=edt(()->{boton(raiz,"Proceso").doClick(0);
            return componentes(raiz).filter(PanelProceso.class::isInstance).map(PanelProceso.class::cast).findFirst().orElseThrow();});
        JSlider barra=edt(()->componentes(panel).filter(JSlider.class::isInstance).map(JSlider.class::cast).findFirst().orElseThrow());
        var pulso=new CountDownLatch(1);
        edt(()->{
            exigir(panel.isVisible() && !boton(panel,"Anterior").isEnabled(),"Apertura desde navegación");
            boton(panel,"Siguiente").doClick(0); var vista=leerVista(panel);
            boton(panel,"Anterior").doClick(0); boton(panel,"Siguiente").doClick(0);
            exigir(vista.equals(leerVista(panel)),"Se alteró la línea, el nodo o el valor");
            barra.addChangeListener(e->pulso.countDown()); boton(panel,"Automático").doClick(0);
            exigir(boton(panel,"Pausar").isEnabled(),"No arrancó el automático"); return null;
        });
        exigir(pulso.await(4,TimeUnit.SECONDS),"No avanzó el temporizador");
        edt(()->{
            boton(panel,"Anterior").doClick(0); exigir(boton(panel,"Automático").isEnabled(),"Manual no detuvo el reloj");
            boton(panel,"Automático").doClick(0); boton(raiz,"Comparación").doClick(0);
            exigir(boton(panel,"Automático").isEnabled(),"Salir no detuvo el reloj");
            boton(raiz,"Proceso").doClick(0);
            boton(panel,"Automático").doClick(0);
            var operacion=componentes(panel).filter(JComboBox.class::isInstance).map(JComboBox.class::cast)
                    .filter(c->"Cifrar".equals(c.getSelectedItem())).findFirst().orElseThrow();
            operacion.setSelectedItem("Descifrar");
            exigir(barra.getValue()==0 && boton(panel,"Automático").isEnabled(),"Cambio de configuración");
            barra.setValue(barra.getMaximum()-1); boton(panel,"Automático").doClick(0); return null;
        });
        long limite=System.nanoTime()+TimeUnit.SECONDS.toNanos(4);
        while (!edt(()->barra.getValue()==barra.getMaximum()) && System.nanoTime()<limite) Thread.sleep(30);
        edt(()->{
            exigir(!boton(panel,"Siguiente").isEnabled() && !boton(panel,"Automático").isEnabled(),"Final del recorrido");
            for (String familia : List.of("Hill","DES","AES","Flujo")) {
                selector(panel,"Cifrador").setSelectedItem(familia);
                var variantes=selector(panel,"Variante");
                for (int i=0; i<variantes.getItemCount(); i++) {
                    variantes.setSelectedIndex(i);
                    for (String sentido : List.of("Cifrar","Descifrar")) {
                        selector(panel,"Operación").setSelectedItem(sentido);
                        barra.setValue(barra.getMaximum()/2);
                        var antes=leerVista(panel);
                        boton(panel,"Anterior").doClick(0); boton(panel,"Siguiente").doClick(0);
                        exigir(antes.equals(leerVista(panel)),"Restauración visual de "+variantes.getSelectedItem()+" "+sentido);
                    }
                }
            }
            if (args.length>0) {
                selector(panel,"Cifrador").setSelectedItem("AES");
                selector(panel,"Modo").setSelectedItem(Modo.CBC);
                selector(panel,"Operación").setSelectedItem("Cifrar");
                while (!leerVista(panel).contains("ShiftRows") && barra.getValue()<barra.getMaximum())
                    barra.setValue(barra.getValue()+1);
                raiz.setSize(1120,700);
                componentes(raiz).filter(Container.class::isInstance).map(Container.class::cast).forEach(Container::doLayout);
                BufferedImage img=new BufferedImage(1120,700,BufferedImage.TYPE_INT_RGB);
                Graphics2D g=img.createGraphics(); raiz.printAll(g); g.dispose();
                javax.imageio.ImageIO.write(img,"png",Path.of(args[0]).toFile());
            }
            return null;
        });
    }
}
