# Dokploy (opcional)

La integración es **de solo lectura** y está desactivada por defecto. Si no la
necesitas, no configures nada: el panel Cloud mostrará "disabled" sin errores.

## 1. API key de solo lectura

En Dokploy crea una API key con permisos mínimos (lectura de proyectos y despliegues)
y guárdala en un archivo root-only:

```bash
sudo install -d -m 0750 /etc/open-noc
sudo install -m 0640 -o root -g open-noc /dev/null /etc/open-noc/dokploy.key
sudo nano /etc/open-noc/dokploy.key     # pega la clave, sin comillas
```

## 2. Configuración

```json
"dokploy": {
  "enabled": true,
  "url": "http://127.0.0.1:3000",
  "key_file": "/etc/open-noc/dokploy.key"
}
```

Reinicia `open-noc-server.service`. El panel consulta `project.all` y
`deployment.allCentralized`; nunca escribe en Dokploy.

## 3. Docker local

El resumen de contenedores usa la operación `docker_overview` del agente
(`docker ps`, `docker stats`, `docker service ls`, `docker system df`). Es de solo
lectura y requiere que el usuario del agente pueda ejecutar `docker`.

## 4. Desplegar OpenNOC con Dokploy

OpenNOC no necesita Dokploy para funcionar. Si quieres alojarlo ahí:

- Crea una aplicación con Dockerfile usando el `docker/Dockerfile` de este repositorio.
- Publica el puerto 8088 solo en una red privada y termina TLS en tu proxy.
- Define `OPENNOC_ADMIN_PASSWORD` como secreto y monta un volumen para `/data`.
- Recuerda que en contenedor solo funciona el modo DEMO/solo lectura; el agente
  privilegiado debe correr en el host.
