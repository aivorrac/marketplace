<?php

namespace App\Interfaces;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\JsonResponse;

interface CrudInterface {
    public function create(Request $request) : JsonResponse;
    public function read(Request $request) : JsonResponse ;
    public function update(Request $request) : JsonResponse;
    public function delete(Request $request)  : JsonResponse;
}