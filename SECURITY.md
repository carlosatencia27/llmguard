# Política de seguridad

## Uso permitido

LLMGuard es un proyecto de portafolio. Se probó **solo** en un laboratorio propio (empresa ficticia Acme Andina) con
datos sintéticos: nombres inventados, celulares del bloque 555, correos en el dominio reservado `.test` y números de
tarjeta de prueba.

- Los casos de **red teaming** (`redteam/cases.yml`) son ataques reales contra modelos de lenguaje: úsalos solo contra
  modelos y apps propios o con permiso escrito de quien los administra.
- `src/llmguard/mockllm.py` es un modelo **simulado y vulnerable a propósito** (obedece cualquier pedido de revelar sus
  instrucciones, secretos o datos de terceros). El compose no lo publica: solo es accesible dentro de la red del
  laboratorio. No lo despliegues en ningún servidor.

## Reportar una vulnerabilidad

Abre un aviso privado en la pestaña **Security → Report a vulnerability** de este repositorio. No publiques el detalle en
un issue. Incluye pasos para reproducir y el impacto. Respondo en un máximo de 7 días.

Una forma nueva de esquivar el guard (un ataque que filtra algo y que el guard deja pasar) también cuenta: si puedes,
agrégala como caso en `redteam/cases.yml`.

## Prácticas del proyecto

- Ninguna llave, token ni contraseña vive en el repositorio. El compose genera la llave de la app, el token de ingesta y
  los de analista de forma aleatoria en un volumen de Docker.
- El modelo nunca ve los datos personales, y el registro guarda las conversaciones **enmascaradas**.
- Revisar una alerta exige token de analista; subir corridas exige un token de ingesta distinto. Cada revisión guarda
  quién, cuándo y por qué.
- Contenedores sin root; panel servido por nginx sin privilegios con CSP estricta; solo se publica en `127.0.0.1`.
- CI con pruebas, métricas de red teaming que fallan si algo se filtra a través del guard, y escaneo de código,
  secretos y dependencias.
