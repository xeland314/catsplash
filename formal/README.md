# Verificación formal de Catsplash

Modelo en Lean 4 de la cadena `FORWARD` de iptables y de las sesiones de Catsplash, sin dependencias externas.

Pregunta que responde: **¿puede salir a Internet un cliente no autenticado, expulsado, expirado o tras un fallo?**

Respuesta corta: no. La única excepción es temporal: si falla el borrado de una regla o `catsctl` actúa a la vez que el servicio, el acceso dura hasta la siguiente reconciliación completa (cada 10 s).

```bash
cd formal
lake build
```

`lake build` falla si alguna prueba está incompleta (`sorry`) o usa axiomas ajenos a los estándar de Lean.

## Qué está demostrado

| Teorema | Significado |
|---|---|
| `accepts_iff` | Con la regla `DROP` puesta, un paquete del cliente sale si y solo si su MAC e IP exactas tienen un `ACCEPT` por encima. Una conexión ya abierta no da ningún privilegio. |
| `unauthenticated_blocked` | En cualquier estado alcanzable, un cliente desconocido, pendiente, expulsado o borrado no saca ningún paquete. |
| `Inv.start` | Arrancar restablece la seguridad desde cualquier estado previo, por ejemplo tras una caída a mitad de una operación. |
| `init_steps_drop` | Si una caída dejó puesta la regla `DROP`, hay una en cada paso de `Init`: rearrancar nunca abre la red. |
| `reap_expired` | Tras una pasada del reaper, solo sale quien tenía la sesión vigente, aunque falle la base de datos. |
| `overQuota_refused` | Un cliente pendiente con la cuota agotada no puede volver a autenticarse. |
| `auth_access` | Desde cualquier estado, aceptar de nuevo los términos da acceso si esta vez no falla nada y queda cuota. Nadie se queda bloqueado como autenticado pero sin Internet. |
| `forwarding_off` | Con el reenvío desactivado, quitar la regla `DROP` al parar no abre la red. |
| `reconcile_heals` | Tras cualquier intercalado de operaciones y cualquier fallo, una reconciliación completa deja con acceso solo a los clientes autenticados. |

## Hipótesis

`unauthenticated_blocked` y `reap_expired` suponen que:

1. Al expulsar, expirar o borrar a un cliente, el `iptables -D` de su regla de subida no falla. Autenticar, `catsctl auth`, cambiar el ancho de banda y arrancar son seguros falle lo que falle.
2. Las operaciones no se intercalan. Dentro del servicio lo garantiza `DB.SessionMu`; `catsctl` es otro proceso.

`reconcile_heals` no necesita ninguna de las dos: solo que la pasada se complete sin errores. Si falla, se reintenta a los 10 s.

`Init` tiene que haber terminado bien; si no puede poner `DROP`, el proceso se detiene.

## Fallos encontrados con el modelo

Al intentar demostrar la propiedad sobre la v0.2.1 aparecieron cuatro casos en los que un cliente **no autenticado** conservaba la salida. Están en `Catsplash/Counterexamples.lean`.

| Teorema | Causa en la v0.2.1 | Corrección |
|---|---|---|
| `failed_delete` | `BlockClient` ignoraba los errores de `iptables -D`. Con `iptables-legacy`, ocurre si otro proceso tiene el candado. | Se espera al candado (`-w 5`), se devuelve el error y la reconciliación lo reintenta. |
| `old_catsctl_auth_new_ip` | `catsctl auth` con una IP nueva dejaba la regla de la anterior. | Se quita antes la regla anterior. |
| `race_leaks` | Una expulsión entre los dos pasos de una autenticación. | `DB.SessionMu` dentro del servicio, y reconciliación para `catsctl`. |
| `old_init_window` | `Init` borraba `DROP` antes de insertar la nueva. | Se inserta sin borrar la anterior; `Teardown` quita todas las copias. |

`failed_delete` y `race_leaks` siguen siendo posibles de forma temporal, y `reconcile_heals` demuestra que se reparan.

## Qué queda fuera del modelo

- **La correspondencia con Go es manual.** Las definiciones siguen el código función a función, pero ninguna herramienta comprueba que coincidan. Si cambian `firewall/`, `state/` o los handlers, hay que revisar el modelo.
- **Falsificar MAC e IP.** El modelo identifica al cliente por esos datos, igual que Catsplash.
- **El tiempo entre pasadas del reaper.** Una sesión expirada conserva la salida hasta la siguiente pasada (cada 10 s), también si expiró con Catsplash parado y se restaura al arrancar.
- **Tráfico entre clientes de la misma WiFi.** Los teoremas tratan del tráfico que sale de ella.
- **Reglas de otros programas** (Docker, una VPN) por encima de las de Catsplash, e IPv6, que `iptables` no filtra.
- **Parar Catsplash con el reenvío ya activado antes de arrancar.** En ese caso se deja activado y se quita `DROP`.
