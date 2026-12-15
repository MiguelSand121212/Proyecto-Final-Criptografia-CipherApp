param([switch]$Pruebas)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

foreach ($herramienta in @('javac','jar','java')) {
    if (-not (Get-Command $herramienta -ErrorAction SilentlyContinue)) {
        throw 'Instala un JDK 21 o posterior y agrega su directorio bin al PATH.'
    }
}
$raiz = Join-Path $PSScriptRoot 'src/main/java/cripto'
$build = Join-Path $PSScriptRoot 'build'
$dist = Join-Path $PSScriptRoot 'dist/CipherApp'
$null = New-Item -ItemType Directory -Force -Path $build, $dist
$sesion = Join-Path $build ([guid]::NewGuid().ToString('N'))
$lib = Join-Path $sesion 'lib'
$panel = Join-Path $sesion 'panel'
$test = Join-Path $sesion 'test'
$null = New-Item -ItemType Directory -Path $lib, $panel, $test -Force

function Ejecutar([string]$programa, [string[]]$argumentos) {
    & $programa @argumentos
    if ($LASTEXITCODE -ne 0) { throw "Fallo al ejecutar $programa (codigo $LASTEXITCODE)." }
}
try {
    $opciones = @('--release','21','-encoding','UTF-8')
    $fuentesLib = foreach ($paquete in @('biblioteca','cifradodescifrado','modooperacion','flujo','seguridad','laboratorio','servidor')) {
        (Get-ChildItem -LiteralPath (Join-Path $raiz $paquete) -Filter '*.java').FullName
    }
    Ejecutar javac ($opciones + @('-d',$lib) + $fuentesLib)
    # Las fuentes acompañan a su propio bytecode para la vista de Proceso.
    foreach ($paquete in @('biblioteca','cifradodescifrado','modooperacion','flujo')) {
        $destinoFuentes = Join-Path $lib "fuentes/cripto/$paquete"
        $null = New-Item -ItemType Directory -Force $destinoFuentes
        Get-ChildItem -LiteralPath (Join-Path $raiz $paquete) -Filter '*.java' | Copy-Item -Destination $destinoFuentes
    }
    $jarLib = Join-Path $sesion 'biblioteca-cripto.jar'
    Ejecutar jar @('--create','--file',$jarLib,'--main-class','cripto.servidor.Servidor','-C',$lib,'.')

    $fuentesPanel = @((Join-Path $raiz 'Main.java')) + (Get-ChildItem -LiteralPath (Join-Path $raiz 'panel') -Filter '*.java').FullName
    Ejecutar javac ($opciones + @('-classpath',$jarLib,'-d',$panel) + $fuentesPanel)
    $manifiesto = Join-Path $sesion 'MANIFEST.MF'
    [IO.File]::WriteAllLines($manifiesto, @('Manifest-Version: 1.0','Main-Class: cripto.Main','Class-Path: biblioteca-cripto.jar',''), [Text.Encoding]::ASCII)
    $jarApp = Join-Path $sesion 'Cifra.jar'
    Ejecutar jar @('--create','--file',$jarApp,'--manifest',$manifiesto,'-C',$panel,'.')

    if ($Pruebas) {
        $cp = $jarApp + [IO.Path]::PathSeparator + $jarLib
        $fuentesTest = (Get-ChildItem -LiteralPath 'src/test/java' -Recurse -Filter '*.java').FullName
        Ejecutar javac ($opciones + @('-classpath',$cp,'-d',$test) + $fuentesTest)
        $recursosTest = Join-Path $PSScriptRoot 'src/test/resources'
        $cp = $test + [IO.Path]::PathSeparator + $recursosTest + [IO.Path]::PathSeparator + $cp
        foreach ($clase in @('cripto.panel.PruebasArchivos','cripto.biblioteca.PruebasCompatibilidad','pruebas.PruebasBloques','pruebas.PruebasSeguridad','pruebas.PruebasDiagramas','pruebas.PruebasBiblioteca','pruebas.PruebasLaboratorio','cripto.panel.PruebasPanel','cripto.panel.PruebasVistasLaboratorio','cripto.panel.PruebasProceso')) {
            Ejecutar java @('-Djava.awt.headless=true','-cp',$cp,$clase)
        }
    }
    Copy-Item -LiteralPath $jarLib,$jarApp -Destination $dist -Force
    Write-Host 'Listo. Ejecuta Iniciar.cmd para abrir Cifra.'
} finally {
    $destinoTemporal = (Resolve-Path -LiteralPath $sesion).Path
    $directorioBuild = (Resolve-Path -LiteralPath $build).Path
    if ([IO.Path]::GetDirectoryName($destinoTemporal) -eq $directorioBuild -and
        [IO.Path]::GetFileName($destinoTemporal) -match '^[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $destinoTemporal -Recurse -Force
    }
}
