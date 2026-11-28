import json

import pytest

from apishield.importers.openapi import ImportErrorInvalid, load_document, parse_openapi
from apishield.importers.postman import detect_and_parse, parse_postman

SWAGGER = {
    "swagger": "2.0", "info": {"title": "Pets", "version": "1"}, "host": "pets.example.com",
    "basePath": "/v1", "schemes": ["https"],
    "securityDefinitions": {"key": {"type": "apiKey", "in": "query", "name": "api_key"}},
    "paths": {"/pets/{id}": {
        "parameters": [{"name": "id", "in": "path", "type": "integer"}],
        "get": {"security": [{"key": []}], "responses": {"200": {"description": "ok"}}},
        "put": {"parameters": [{"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Pet"}}],
                "responses": {"200": {"description": "ok"}}}}},
    "definitions": {"Pet": {"type": "object", "properties": {"name": {"type": "string"},
                                                             "parent": {"$ref": "#/definitions/Pet"}}}},
}

OPENAPI_YAML = """
openapi: 3.1.0
info: {title: Shop, version: 2.0.0}
servers:
  - url: https://{env}.shop.example.com/api
    variables: {env: {default: staging}}
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
  schemas:
    Order: {type: object, properties: {id: {type: integer}, item: {type: string}}}
security: [{bearer: []}]
paths:
  /orders:
    get:
      deprecated: true
      parameters: [{name: limit, in: query, schema: {type: integer}}]
      responses: {'200': {description: ok}}
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/Order'}
            example: {item: book}
      responses: {'201': {description: created}}
  /public:
    get: {security: [], responses: {'200': {description: ok}}}
  /external:
    get:
      parameters: [{$ref: 'https://evil.example/params.yaml'}]
      responses: {'200': {description: ok}}
"""


def test_openapi_v3_yaml():
    api = parse_openapi(OPENAPI_YAML)
    assert api.format == "openapi" and api.title == "Shop"
    assert api.servers == ["https://staging.shop.example.com/api"]
    eps = {e.key: e for e in api.endpoints}
    assert eps["GET /orders"].deprecated and eps["GET /orders"].requires_auth is True
    assert eps["GET /public"].requires_auth is False
    post = eps["POST /orders"]
    assert post.request_body["schema"]["properties"]["item"]["type"] == "string"
    assert json.loads(post.example_body) == {"item": "book"}
    assert any("External $ref" in w for w in api.warnings)


def test_swagger_v2_with_circular_ref():
    api = parse_openapi(SWAGGER)
    assert api.format == "swagger" and api.servers == ["https://pets.example.com/v1"]
    put = next(e for e in api.endpoints if e.method == "PUT")
    assert put.request_body["schema"]["properties"]["parent"].get("x-circular-ref") or \
        put.request_body["schema"]["properties"]["parent"]
    get = next(e for e in api.endpoints if e.method == "GET")
    assert get.parameters[0]["schema"]["type"] == "integer" and get.requires_auth is True


@pytest.mark.parametrize("doc", ["", "[1,2]", "openapi: 2.0\npaths: {}", '{"swagger": "2.0"}',
                                 "!!python/object/apply:os.system ['id']"])
def test_invalid_documents(doc):
    with pytest.raises(ImportErrorInvalid):
        parse_openapi(doc)


def test_yaml_alias_bomb_rejected():
    bomb = "a: &a [x]\n" + "".join(f"b{i}: [*a, *a, *a]\n" for i in range(600))
    with pytest.raises(ImportErrorInvalid, match="alias"):
        load_document(bomb)


def test_size_limit():
    with pytest.raises(ImportErrorInvalid, match="limit"):
        load_document(b"{" + b" " * (11 * 1024 * 1024) + b"}")


POSTMAN = {
    "info": {"name": "Collection", "schema":
             "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "variable": [{"key": "base", "value": "https://api.example.com"}],
    "event": [{"listen": "prerequest", "script": {"exec": ["pm.environment.set('x', 1)"]}}],
    "item": [
        {"name": "Users", "item": [
            {"name": "Get user", "request": {"method": "GET", "url": {
                "raw": "{{base}}/users/:id?verbose=true",
                "query": [{"key": "verbose", "value": "true"}],
                "variable": [{"key": "id", "value": "7"}]},
                "header": [{"key": "Authorization", "value": "Bearer secret"},
                           {"key": "Accept", "value": "application/json"}]}},
            {"name": "Create", "request": {"method": "POST", "url": "{{base}}/users",
                                           "body": {"mode": "raw", "raw": '{"name": "a"}'}}},
        ]},
        {"name": "Broken", "request": {"method": "GET", "url": "{{undefined}}/x"}},
    ],
}


def test_postman_import():
    api = parse_postman(POSTMAN)
    assert api.servers == ["https://api.example.com"]
    eps = {e.key: e for e in api.endpoints}
    assert "GET /users/{id}" in eps and "POST /users" in eps
    get = eps["GET /users/{id}"]
    assert "Authorization" not in get.example_headers  # credentials never imported
    assert get.tags == ["Users"]
    assert any("never executed" in w for w in api.warnings)
    assert any("unresolved" in w for w in api.warnings)


def test_detect_and_parse():
    assert detect_and_parse(json.dumps(POSTMAN)).format == "postman"
    assert detect_and_parse(json.dumps(SWAGGER)).format == "swagger"
    with pytest.raises(ImportErrorInvalid):
        detect_and_parse('{"foo": 1}')
