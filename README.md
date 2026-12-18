# Netmeter

Netmeter es un monitor de red para Ubuntu con GNOME. Muestra el tráfico TCP y UDP por proceso, conserva un historial local de siete días y ofrece un indicador en la barra superior.

## Requisitos

- Ubuntu con GNOME y soporte AppIndicator habilitado en GNOME Shell.
- Un kernel que exponga BTF en `/sys/kernel/btf/vmlinux` y permita cargar los probes requeridos.
- `bpftrace`, Python 3, GTK 3, PyGObject y Ayatana AppIndicator.
- Una cuenta de usuario normal con permisos para ejecutar `sudo` durante la instalación.

El instalador comprueba que los paquetes ya estén instalados. Desde la carpeta del proyecto, instala los requisitos y ejecuta el instalador:

```sh
sudo apt update
sudo apt install bpftrace python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1
sudo ./install.sh
```

`install.sh` instala la interfaz en `/usr/local/lib/netmeter`, configura y habilita el servicio `netmeter.service`, registra el inicio del indicador al iniciar sesión y añade tu usuario al grupo `netmeter`. En la primera instalación, cierra la sesión de Ubuntu y vuelve a entrar para que GNOME reconozca el nuevo grupo.

## Abrir Netmeter

El servicio de recolección se inicia con el sistema y el indicador se inicia al entrar en GNOME. Busca el icono de Netmeter en la barra superior, cerca de los iconos del sistema, y elige **Mostrar consumo de internet**. La ventana también se puede abrir desde el menú de aplicaciones buscando **Netmeter**.

Si solo quieres abrir el panel desde una terminal:

```sh
/usr/local/lib/netmeter/app.py --panel
```

El botón **Ocultar** cierra el panel, pero deja el indicador y la medición activos. La opción **Salir** del menú del indicador cierra la interfaz; el servicio del sistema continúa midiendo y guardando datos.

## Pestañas

- **En vivo:** velocidad de descarga y subida, acumulado desde que se inició el recolector, lista de procesos y proceso con mayor velocidad en la última muestra. También puede mostrar una comparación con los contadores de las interfaces de red de Ubuntu.
- **Hoy:** bytes enviados y recibidos por proceso desde la medianoche local.
- **Historial:** gráfico de tráfico de la última hora, las últimas 24 horas o los últimos siete días. Permite filtrar por proceso.
- **Dominios:** destinos con más consumo desde la medianoche, con total, descarga y subida. Si no se asocia un dominio, se muestra la IP.
- **Configuración:** intervalos de actualización visual, orden de la lista, pestaña inicial, ventana siempre encima, comparación con Ubuntu y opciones de mantenimiento del historial.

Los cambios de configuración se guardan automáticamente. La vista En vivo se puede actualizar cada 1, 2 o 5 segundos. Hoy, Historial y Dominios se actualizan cada 15, 30 o 60 segundos. Estos intervalos controlan la interfaz y las consultas; el servicio recoge los eventos de red continuamente y publica muestras aproximadamente cada segundo.

## Medición y precisión

El servicio usa `bpftrace` y probes eBPF del kernel para contar los bytes que los procesos envían y reciben mediante TCP y UDP. Agrupa las muestras por PID y hora de inicio del proceso para evitar confusiones cuando Linux reutiliza un PID. El servicio necesita permisos elevados para cargar los probes.

La medición cuenta bytes procesados en las llamadas de socket observadas; no lee el contador de la interfaz para asignar tráfico a procesos. Por eso los valores no tienen que coincidir exactamente con los de Ubuntu: los contadores de interfaz pueden incluir cabeceras, retransmisiones, tráfico del sistema u otros bytes que Netmeter no atribuya a una aplicación. También pueden quedar fuera rutas que no pasen por los puntos observados, por ejemplo algunas operaciones con `io_uring` o `sendfile`.

La comparación de **En vivo** acumula desde el inicio del recolector los cambios de los contadores de las interfaces asociadas a la ruta predeterminada. Sirve como referencia general y no como una igualdad exacta.

La atribución de **Dominios** es aproximada. Netmeter asocia las IP observadas con respuestas DNS visibles capturadas en el equipo. DNS cifrado, cachés DNS, VPN, proxy, IP compartidas, sockets UDP sin conexión y algunas respuestas IPv6 pueden impedir o mezclar esa asociación. En esos casos se conserva la IP cuando está disponible. El tráfico puede aparecer bajo el proceso intermediario (por ejemplo, una VPN o proxy) en lugar de la aplicación que originó la solicitud.

## Datos y mantenimiento

- **Base de datos:** `/var/lib/netmeter/history.sqlite3`. Guarda las muestras por proceso y los acumulados por destino, incluso si se cierra el panel o se reinicia el equipo.
- **Preferencias:** `~/.config/netmeter/settings.json`. Son específicas del usuario.
- **Excluir procesos:** en Configuración, escribe los nombres separados por comas o líneas, por ejemplo `openvpn`. La coincidencia no distingue mayúsculas. Esos procesos se ocultan y restan de En vivo, Hoy e Historial; las muestras se conservan y el filtro también se aplica al historial anterior. Dominios no se filtra por proceso.
- **Retención:** el servicio elimina automáticamente datos anteriores a siete días aproximadamente una vez por hora.
- **Reconstruir base · conservar últimos 7 días:** crea una base nueva conservando los registros recientes para recuperar espacio.
- **Borrar historial guardado:** elimina los datos históricos de procesos y dominios. La medición en vivo y las preferencias se mantienen.

Los acumulados en vivo empiezan de nuevo cuando se reinicia el servicio; el historial guardado se conserva. La información por dominio solo empieza a acumularse después de instalar la versión que incluye esa función.

## Solución de problemas

Consulta el estado del servicio:

```sh
systemctl status netmeter.service
```

Para ver los mensajes recientes del recolector:

```sh
sudo journalctl -u netmeter.service -n 80 --no-pager
```

Si el indicador no aparece, comprueba que la extensión AppIndicator esté habilitada en GNOME y vuelve a entrar en la sesión después de la primera instalación o de añadir el usuario al grupo `netmeter`. Si el panel informa que no puede medir, revisa el registro del servicio: el kernel debe exponer BTF y permitir los probes eBPF que usa `bpftrace`.

Para aplicar una actualización del proyecto, vuelve a ejecutar desde esta carpeta:

```sh
sudo ./install.sh
```

Después, cierra y vuelve a abrir la interfaz para cargar la versión nueva. El instalador reinicia el servicio; los datos guardados en la base se conservan.

## Desarrollo

Para abrir el panel directamente desde el código fuente, con las dependencias instaladas y el servicio activo:

```sh
python3 app.py --panel
```

Las pruebas unitarias del recolector se pueden ejecutar con:

```sh
python3 -m unittest discover -s tests -v
```
