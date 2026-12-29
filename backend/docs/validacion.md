# Reglas de acceso y validación

Se escriben en el docblock del controlador:

```php
/**
 * @Middleware USER
 * @RequestValidation
 * nombre: {REQUIRED, TYPE=string, LENGTH=[3,50]}
 * color: {TYPE=string, ENUM=[rojo,verde]}
 */
```

## Acceso
`@Middleware` seguido de `ANONYMOUS`, `USER`, `MODERATOR` o `ADMIN`.
Sin `@Middleware` no se comprueba **ni el acceso ni la validación**.

## Reglas
| Regla | Significado |
|---|---|
| `REQUIRED` | El campo debe enviarse |
| `TYPE` | `string`, `int` o `double` |
| `LENGTH=[min,max]` | Longitud del texto |
| `RANGE=[min,max]` | Valor numérico permitido |
| `ENUM=[a,b]` | Valores permitidos |
| `ENTITY=Nombre` | El id debe existir en esa entidad |

## Cuidado
- Las listas van entre corchetes.
- No uses `}` dentro de una regla.
- Las reglas mal escritas se **ignoran sin avisar**.
- No escribas `USER`, `ADMIN`, etc. en otras partes del docblock:
  también cuentan para los permisos.