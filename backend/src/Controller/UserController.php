<?php

namespace App\Controller;

/**
 * Implements Entity, Repository and EntityManager
 */
use App\Entity\User;
use App\Repository\UserRepository;
use Doctrine\ORM\EntityManagerInterface;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;

/**
 * Implements classes for parameters and returns
 */
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Implements Routing Annotations
 */
use Symfony\Component\Routing\Annotation\Route;

/**
 * Implements all classes for authentication and JSON Web Token
 */
use Lexik\Bundle\JWTAuthenticationBundle\Services\JWTTokenManagerInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationSuccessHandlerInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Security;
use Lexik\Bundle\JWTAuthenticationBundle\TokenExtractor\AuthorizationHeaderTokenExtractor;
use Lexik\Bundle\JWTAuthenticationBundle\Security\Authentication\Token\JWTUserToken;
use Lexik\Bundle\JWTAuthenticationBundle\Exception\JWTDecodeFailureException;
use Symfony\Component\Security\Http\Attribute\IsGranted;


/**
 * Implements Interfaces
 */
use App\Interfaces\CrudInterface;

/**
 * This class is for develop all the functions in relation with user entity
 */

/**
 * Implements cookie services
 */
use Symfony\Component\HttpFoundation\Cookie;

class UserController extends AbstractController
{
    private EntityManagerInterface $entityManager;
    private UserRepository $userRepository;
    private JWTTokenManagerInterface $jwtManager;
    private UserPasswordHasherInterface $passwordHasher;
    private TokenStorageInterface $tokenStorage;
    private Security $security;

    public function __construct (
        EntityManagerInterface $entityManager, 
        UserRepository $userRepository, 
        JWTTokenManagerInterface $jwtManager, 
        UserPasswordHasherInterface $passwordHasher,
        TokenStorageInterface $tokenStorage,
        Security $security
    ) {    
            $this->entityManager = $entityManager;
            $this->userRepository = $userRepository;
            $this->jwtManager = $jwtManager;
            $this->passwordHasher = $passwordHasher;
            $this->tokenStorage = $tokenStorage;
            $this->security = $security;
    }

        /**
    * @Route("/user/register", name="register", methods={"POST"})
    * @Middleware ANONYMOUS
    * @RequestValidation
    *  email: { TYPE=string, REQUIRED=true, LENGTH=[5,45]
    *  password: { TYPE=string, REQUIRED=true, LENGTH=[8,255]  }
    *  first_name: { TYPE=string, REQUIRED=true, LENGTH=[2,100]  }
    *  last_name: { TYPE=string, REQUIRED=true, LENGTH=[2,100]  }
    *  date_of_birth: {TYPE=string, LENGTH=[10,10]}
    *
    */
    public function create(
        Request $request
    ): JsonResponse {
        
        $data = json_decode($request->getContent(), true) ?? [];
            
        $user = new User();
        
        $email = $data['email'];
        $password = $data['password'];
        $first_name = $data['first_name'];
        $last_name = $data['last_name'];
        $date_of_birth = null;
        if (!empty($data['date_of_birth'])) {
            $value = $data['date_of_birth'];
            $date_of_birth = is_string($value)
                ? \DateTime::createFromFormat('!Y-m-d', $value)
                : false;

            // Formato incorrecto o fecha que no existe (2000-02-31)
            if (!$date_of_birth || $date_of_birth->format('Y-m-d') !== $value) {
                return new JsonResponse(['error' => 'Fecha no válida, usa AAAA-MM-DD'], 400);
            }

            // No puede ser una fecha futura
            if ($date_of_birth > new \DateTime('today')) {
                return new JsonResponse(['error' => 'La fecha no puede ser futura'], 400);
            }
        }

        $created_at = new \DateTimeImmutable();
        $updated_at = new \DateTimeImmutable();

        $errors = [];

        $existingUser = $this->userRepository->findOneBy(['email' => $email]);
        if($existingUser) $errors['email'][] = 'This user exist with this email';
        if(!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors['email'][] = 'This format is not suitable';

        if(!preg_match('/[A-Z]/', $password)) $errors['password'][] = 'The password must be capitalized';
        if(!preg_match('/[a-z]/', $password)) $errors['password'][] = 'The password must have minuscules';
        if(!preg_match('/[0-9]/', $password)) $errors['password'][] = 'The password must have numeros';
        if(!preg_match('/[\W_]/', $password)) $errors['password'][] = 'The password must have special face characters';
        
        if(count($errors) != 0) return new JsonResponse($errors, Response::HTTP_BAD_REQUEST);
        
        $user->setEmail($email);
        $hashedPassword = $this->passwordHasher->hashPassword($user, $password);
        $user->setPassword($hashedPassword);
        $user->setFirstName($first_name);
        $user->setLastName($last_name);
        if (!empty($data['date_of_birth'])) $user->setDateOfBirth($date_of_birth);
        $user->setRole("user");
        $user->setIsActive(true);
        $user->setCreatedAt($created_at);
        $user->setUpdatedAt($updated_at);
        
        $this->entityManager->persist($user);
        $this->entityManager->flush();

        return new JsonResponse([ 'message' => 'User registered' ],  Response::HTTP_OK);
    }

    /**
     * @Route("/user/login", name="login", methods={"POST"})
     * @Middleware ANONYMOUS
     * @RequestValidation
     *  email: { TYPE=string, REQUIRED=true }
     *  password: { TYPE=string, REQUIRED=true }
     */
    public function login(
        Request $request
    ): JsonResponse {
        $data = json_decode($request->getContent(), true) ?? [];        
        
        $user = $this->userRepository->findOneBy(['email' => $data['email']]);
        
        if(!$user)  return new JsonResponse(['message' => 'Incorrect credentials'], Response::HTTP_UNAUTHORIZED);

        if($user->getRole() !== "admin" && !$user->isActive()) return new JsonResponse(["banned" => "This user is not active"]);


        if (!$this->passwordHasher->isPasswordValid($user, $data['password'])) {
            return new JsonResponse(['message' => 'Credencials incorrectes'], Response::HTTP_UNAUTHORIZED);
        }
    
        $token = $this->jwtManager->create($user);
        
        $rValue = [ 'id' => $user->getId(),
                    'first_name' => $user->getFirstName(),
                    'email' => $user->getEmail(),
                    'role' => $user->getRole(),
                    'created_at' => $user->getCreatedAt(),
                    'is_active' => $user->isActive() ];
        $response = new JsonResponse($rValue, Response::HTTP_OK);
        
        $response->headers->setCookie(
            Cookie::create('BEARER')
                ->withValue($token)
                ->withExpires(time() + 3600)
                ->withPath('/')
                ->withHttpOnly(true)
                ->withSecure(false)   // false en http, true en https
                ->withSameSite('lax')
        );
        
        return $response;
    }
    /**
     * @Route("/user/logout", name="logout", methods={"POST"})
     * @Middleware ANONYMOUS USER ADMIN
     */
    public function logout(): JsonResponse
    {
        $response = new JsonResponse(['message' => 'Logged out'], Response::HTTP_OK);

        $expiredCookie = Cookie::create('BEARER')
            ->withHttpOnly(true)
            ->withSecure(false)
            ->withSameSite('lax')
            ->withPath('/')
            ->withExpires(new \DateTime('-1 hour'));

        $response->headers->setCookie($expiredCookie);

        return $response;
    }

    /**
     * @Route("/user/me", name="me", methods={"GET"})
     * @Middleware ANONYMOUS USER MODERATOR ADMIN
     */
    public function me(Request $request): JsonResponse
    {
        $tokenString = $request->cookies->get('BEARER');
        if (!$tokenString) {
            return new JsonResponse(['valid' => false, 'error' => "No s'ha trobat token"]);
        }

        try {
            $jwtToken = new JWTUserToken();
            $jwtToken->setRawToken($tokenString);
            $this->jwtManager->decode($jwtToken);
            
            $payload = $this->jwtManager->decode($jwtToken);

            if (!$payload) {
                return new JsonResponse(['valid' => false, 'error' => 'Token invalid o expirat']);
            }

            $user = $this->userRepository->findOneBy(["email" => $payload['username']]);

            return new JsonResponse([
                    'valid' => true,
                    'user' => [
                        'id' => $user->getId(),
                        'email' => $user->getEmail(),
                        'name' => $user->getFirstName(),
                        'roles' => $user->getRoles(),
                    ],
                ]);
        } catch (JWTDecodeFailureException $e) {
            return new JsonResponse(['valid' => false, 'error' => $e->getMessage()]);
        }
    }



    /**
     * @Route("/user/{id}", name="user", methods={"GET"})
     * @Middleware ANONYMOUS
     * @RequestValidation
     *  id: { TYPE=int, REQUIRED=true, ENTITY=User }
     */
    public function getById(
        Request $request
    ): JsonResponse{

        $data = $request->query->all() ?? [];
        
        $id = $data["id"];
        
        $user = $this->userRepository->findOneBy(['id' => $id]);
        
        if(!$user) return new JsonResponse(["message" => "This user doesn't exist"], Response::HTTP_BAD_REQUEST);
        return new JsonResponse(['id' => $user->getId(),
                                'email' => $user->getEmail(),
                                'name' => $user->getFirstName(),
                                'role' => $user->getRole(),
                                'is_active' => $user->isActive(),
                                'created_at' => $user->getCreatedAt()], Response::HTTP_OK);

    }

    /**
     * @Route("/user/exists/{email}", name="user_exist", methods={"GET"})
     * @Middleware ANONYMOUS
     * @RequestValidation
     *  email: { TYPE=string, REQUIRED=true }
     */
    public function exists(
        Request $request
    ): JsonResponse{

        $data = $request->query->all() ?? [];
        
        $email = $data["email"];
        
        $user = $this->userRepository->findOneBy(['email' => $email]);
        
        if($user) return new JsonResponse(["exists" => true]);
        else return new JsonResponse(["exists" => false]);

    }
}
