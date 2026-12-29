<?php

namespace App\EventSubscriber;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\JsonResponse;

use App\Repository\UserRepository;
use Doctrine\ORM\EntityManagerInterface;

use Lexik\Bundle\JWTAuthenticationBundle\Encoder\JWTEncoderInterface;
use Lexik\Bundle\JWTAuthenticationBundle\TokenExtractor\AuthorizationHeaderTokenExtractor;

use Symfony\Component\HttpFoundation\Cookie;


class DocMiddlewareSubscriber implements EventSubscriberInterface
{
    private JWTEncoderInterface $jwtEncoder;
    private EntityManagerInterface $entityManager;
    private UserRepository $userRepository;

    public function __construct(JWTEncoderInterface $jwtEncoder, EntityManagerInterface $entityManager, UserRepository $userRepository)
    {
        $this->jwtEncoder = $jwtEncoder;
        $this->entityManager = $entityManager;
        $this->userRepository = $userRepository;
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::CONTROLLER => 'onKernelController',
        ];
    }

    public function onKernelController(ControllerEvent $event): void
    {
        $controller = $event->getController();

        if (!is_array($controller)) {
            return;
        }

        [$controllerObject, $methodName] = $controller;

        $reflection = new \ReflectionMethod($controllerObject, $methodName);

        $docComment = $reflection->getDocComment();
        if (!$docComment || strpos($docComment, '@Middleware') === false) return; 

        $requiresAnon = strpos($docComment, 'ANONYMOUS') !== false;
        $requiresUser = strpos($docComment, 'USER') !== false;
        $requiresMod = strpos($docComment, 'MODERATOR') !== false;
        $requiresAdmin = strpos($docComment, 'ADMIN') !== false;

        
        $request = $event->getRequest();
        $method = $request->getMethod();
        $data = [];

      if ($request->isMethod('GET')) {
            $data = $request->query->all();
        } elseif (in_array($request->getMethod(), ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            try {
                $data = $request->getPayload()->all();
            } catch (\Symfony\Component\HttpFoundation\Exception\JsonException) {
               $event->setController(fn() => new JsonResponse(['error' => 'JSON no válido'], 400));
                return;
            }

            if ($request->isMethod('DELETE') && $data === []) {
                $data = $request->query->all();
            }
        } else {
            $data = [];
        }

        if (strpos($docComment, '@RequestValidation') !== false) {

            $rules = $this->parseValidationRules($docComment);

            $errors = $this->validateRequestData($data ?? [], $rules);
    
            if (!empty($errors)) {
                $event->setController(fn() => new JsonResponse([
                    'error'   => 'Validation failed',
                    'details' => $errors
                ], 400));
                return;
            }
        }

        if(!$requiresAnon){
            $token = $request->cookies->get('BEARER');
            if (!$token) {
                $extractor = new AuthorizationHeaderTokenExtractor('Bearer', 'Authorization');
                $token = $extractor->extract($request);
            }

            if (!$token) {
                $event->setController(fn() => new Response('JWT not found', 401));
                return;
            }

            try {
                $payload = $this->jwtEncoder->decode($token);
            } catch (\Exception $e) {
                $event->setController(fn() => new Response('Invalid JWT', 401));
                return;
            }

            $email = $payload['username'] ?? null;
            
            if (!$email) {
                $event->setController(fn() => new Response('Invalid JWT: no email', 401));
                return;
            }

            $user = $this->userRepository->findOneBy(['email' => $email]);
            if (!$user) {
                $event->setController(fn() => new Response('User not found', 404));
                return;
            }

            $roles = $user->getRoles();

            $accessGranted =
                ($requiresAdmin && in_array('ROLE_ADMIN', $roles, true)) ||
                ($requiresMod && $user->isActive() && array_intersect($roles, ['ROLE_ADMIN', 'ROLE_MODERATOR'])) ||
                ($requiresUser && $user->isActive() && array_intersect($roles, ['ROLE_ADMIN', 'ROLE_MODERATOR', 'ROLE_USER'])) ||
                (!$requiresAdmin && !$requiresMod && !$requiresUser);
            
            
            if (!$accessGranted) {
                $event->setController(fn() => new Response('Access denied 🚫', 403));
                return;
            }
        }
    }


    /**
     * Convierte las reglas escritas en el docblock en un array.
     *
     * Entrada:  precio: {REQUIRED, TYPE=double, RANGE=[1,100]}
     * Salida:   ['precio' => ['TYPE' => 'double', 'RANGE' => [1, 100], 'REQUIRED' => true]]
     *
     * Limitaciones: las reglas no pueden contener "}" y los valores
     * sueltos (fuera de corchetes) no pueden contener comas.
     */
    private function parseValidationRules(string $docComment): array
    {
        $rules = [];

        // Busca cada bloque "campo: { ... }"
        // $match[1] = nombre del campo, $match[2] = lo que hay entre llaves
        if (preg_match_all('/(\w+):\s*{([^}]*)}/', $docComment, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                $field = $match[1];
                $content = $match[2];

                // Dentro del bloque, busca los pares "CLAVE=valor".
                // El valor puede ser una lista [a,b] o un texto hasta la siguiente coma
                if (preg_match_all('/(\w+)\s*=\s*(\[[^\]]*\]|[^,]+)/', $content, $ruleMatches, PREG_SET_ORDER)) {
                    foreach ($ruleMatches as $ruleMatch) {
                        $key = $ruleMatch[1];
                        $value = trim($ruleMatch[2]);

                        // "[1,100]" pasa a ser un array [1, 100]
                        if (str_starts_with($value, '[') && str_ends_with($value, ']')) {
                            $value = array_map('trim', explode(',', trim($value, '[]')));
                            // Los elementos numéricos se convierten a int o float
                            $value = array_map(function($v) {
                                if (is_numeric($v)) {
                                    return strpos($v, '.') !== false ? (float)$v : (int)$v;
                                }
                                return $v;
                            }, $value);
                        }

                        // Los textos "true" y "false" pasan a ser booleanos
                        if ($value === 'true') $value = true;
                        if ($value === 'false') $value = false;

                        $rules[$field][$key] = $value;
                    }
                }

                // REQUIRED no lleva "=", así que se busca aparte
                if (preg_match_all('/\b(REQUIRED)\b/', $content, $flagMatches)) {
                    foreach ($flagMatches[1] as $flag) {
                        $rules[$field][$flag] = true;
                    }
                }
            }
        }

        return $rules;
    }

    private function validateRequestData(array $data, array $rules): array
    {
        $errors = [];

        foreach ($rules as $field => $constraints) {
            $value = $data[$field] ?? null;

            if (($constraints['REQUIRED'] ?? false) && $value === null) {
                $errors[$field][] = "Required field";
                continue;
            }

            if ($value === null) {
                continue;
            }

            if (!is_scalar($value)) {
                $errors[$field][] = "Invalid value";
                continue;
            }

            if (isset($constraints['TYPE'])) {
                if ($constraints['TYPE'] === 'string' && !is_string($value)) {
                    $errors[$field][] = "Must be string";
                }
                if ($constraints['TYPE'] === 'int' && tipoNumerico($value) !== 'int') {
                    $errors[$field][] = "Must be int";
                }
                if ($constraints['TYPE'] === 'double' && tipoNumerico($value) !== 'double') {
                    $errors[$field][] = "Must be double";
                }
            }

           if (isset($constraints['LENGTH']) 
            && is_array($constraints['LENGTH']) 
            && count($constraints['LENGTH']) === 2 
            && $value !== null)
            {
                $valueStr = (string)$value;
                [$min, $max] = $constraints['LENGTH'];
                $len = strlen($valueStr);

                if ($len < $min || $len > $max) {
                    $errors[$field][] = "Length must be between $min and $max";
                }
            }

            if (isset($constraints['RANGE']) && is_int($value)) {
                [$min, $max] = $constraints['RANGE'];
                if ($value < $min || $value > $max) {
                    $errors[$field][] = "Number must be between $min and $max";
                }
            }

            if (isset($constraints['ENUM']) && is_array($constraints['ENUM'])) {
                
                if (!in_array($value, $constraints['ENUM'], true)) {
                    $errors[$field][] = "The value '$value' is not valid. Allowed values: " . implode(', ', $constraints['ENUM']);
                }
            }

            if (isset($constraints['ENTITY']) && $value !== null) {
               $entityClass = "App\\Entity\\" . $constraints['ENTITY'];
               $entity = $this->entityManager->getRepository($entityClass)->find($value);

               if (!$entity) {
                   $errors[$field][] = "The {$constraints['ENTITY']} entity with identity with id {$value} doesn't exist";
               }
            }
        }

        return $errors;
    }
}

function tipoNumerico(mixed $valor): ?string {
    if (!is_numeric($valor)) {
        return null;
    }

    return filter_var($valor, FILTER_VALIDATE_INT) !== false ? 'int' : 'double';
}