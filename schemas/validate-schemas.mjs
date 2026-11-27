#!/usr/bin/env node
// Dependency-free validator for the Toolbox-NetDx JSON contract.
//
//   node schemas/validate-schemas.mjs
//   node schemas/validate-schemas.mjs --check doc.json --against envelope.schema.json
//   tbndx inventory --json | node schemas/validate-schemas.mjs --check - --against inventory.schema.json
//
// Exit code 0 = pass, 1 = failure. Usable directly in CI.
//
// It implements the subset of JSON Schema draft 2020-12 that the contract uses:
// $ref, $defs, type, required, properties, additionalProperties, enum, items,
// minimum, maximum, minLength, pattern, date-time format.

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

const schemaFiles = readdirSync(here)
  .filter((name) => name.endsWith('.schema.json'))
  .sort();

const schemas = new Map(
  schemaFiles.map((name) => [name, JSON.parse(readFileSync(join(here, name), 'utf8'))]),
);

function resolveRef(ref, currentFile) {
  const hash = ref.indexOf('#');
  const filePart = hash < 0 ? ref : ref.slice(0, hash);
  const pointer = hash < 0 ? '' : ref.slice(hash + 1);

  const targetFile = filePart === '' ? currentFile : filePart;
  const target = schemas.get(targetFile);
  if (!target) {
    throw new Error(`reference '${ref}' points at unknown file '${targetFile}'`);
  }

  if (pointer === '') {
    return { schema: target, file: targetFile };
  }

  let node = target;
  for (const rawSegment of pointer.split('/').filter((segment) => segment !== '')) {
    const segment = rawSegment.replace(/~1/g, '/').replace(/~0/g, '~');
    if (node === null || typeof node !== 'object' || !(segment in node)) {
      throw new Error(`reference '${ref}' does not resolve (missing '${segment}')`);
    }
    node = node[segment];
  }

  return { schema: node, file: targetFile };
}

function typeOf(value) {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'number') return Number.isInteger(value) ? 'integer' : 'number';
  return typeof value;
}

function typeMatches(value, expected) {
  const actual = typeOf(value);
  if (expected === 'number') return actual === 'number' || actual === 'integer';
  return actual === expected;
}

function validate(value, schema, currentFile, path, errors) {
  if (schema === true || schema === undefined) return;
  if (schema === false) {
    errors.push(`${path}: schema forbids any value here`);
    return;
  }

  if (schema.$ref !== undefined) {
    const resolved = resolveRef(schema.$ref, currentFile);
    validate(value, resolved.schema, resolved.file, path, errors);
    return;
  }

  if (schema.type !== undefined) {
    const expected = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!expected.some((candidate) => typeMatches(value, candidate))) {
      errors.push(`${path}: expected type ${expected.join('|')}, got ${typeOf(value)}`);
      return;
    }
  }

  if (schema.enum !== undefined && !schema.enum.some((candidate) => candidate === value)) {
    errors.push(`${path}: value ${JSON.stringify(value)} is not one of ${JSON.stringify(schema.enum)}`);
  }

  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      errors.push(`${path}: shorter than minLength ${schema.minLength}`);
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      errors.push(`${path}: does not match pattern ${schema.pattern}`);
    }
    if (schema.format === 'date-time' && Number.isNaN(Date.parse(value))) {
      errors.push(`${path}: is not a valid date-time`);
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${path}: below minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${path}: above maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(value)) {
    if (schema.items !== undefined) {
      value.forEach((item, index) => {
        validate(item, schema.items, currentFile, `${path}[${index}]`, errors);
      });
    }
    return;
  }

  if (value !== null && typeof value === 'object') {
    const properties = schema.properties ?? {};

    if (Array.isArray(schema.required)) {
      for (const name of schema.required) {
        if (!(name in value)) {
          errors.push(`${path}: missing required property '${name}'`);
        }
      }
    }

    for (const [name, propertySchema] of Object.entries(properties)) {
      if (name in value) {
        validate(value[name], propertySchema, currentFile, `${path}.${name}`, errors);
      }
    }

    if (schema.additionalProperties === false) {
      for (const name of Object.keys(value)) {
        if (!(name in properties)) {
          errors.push(`${path}: unexpected property '${name}'`);
        }
      }
    } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
      for (const name of Object.keys(value)) {
        if (!(name in properties)) {
          validate(value[name], schema.additionalProperties, currentFile, `${path}.${name}`, errors);
        }
      }
    }
  }
}

function collectRefs(node, found = []) {
  if (Array.isArray(node)) {
    node.forEach((item) => collectRefs(item, found));
  } else if (node !== null && typeof node === 'object') {
    if (typeof node.$ref === 'string') found.push(node.$ref);
    Object.values(node).forEach((value) => collectRefs(value, found));
  }
  return found;
}

const args = process.argv.slice(2);
const checkIndex = args.indexOf('--check');
const againstIndex = args.indexOf('--against');

let failures = 0;

// ---- Part 1: the schema files themselves -------------------------------------
for (const [file, schema] of schemas) {
  const problems = [];

  if (schema.$schema !== 'https://json-schema.org/draft/2020-12/schema') {
    problems.push('missing or wrong $schema (must be draft 2020-12)');
  }
  if (typeof schema.title !== 'string' || schema.title.length === 0) {
    problems.push('missing title');
  }
  const hasProperties = schema.properties !== undefined || schema.$ref !== undefined;
  if (!hasProperties) {
    problems.push('no properties and no $ref');
  }

  for (const ref of collectRefs(schema)) {
    try {
      resolveRef(ref, file);
    } catch (error) {
      problems.push(error.message);
    }
  }

  if (problems.length === 0) {
    console.log(`  OK   ${file}`);
  } else {
    failures += 1;
    console.log(`  FAIL ${file}`);
    problems.forEach((problem) => console.log(`         ${problem}`));
  }
}

console.log(`\n${schemas.size} schema file(s) checked, ${failures} failed.`);

// ---- Part 2: an optional document check ---------------------------------------
if (checkIndex >= 0 && againstIndex >= 0) {
  const documentPath = args[checkIndex + 1];
  const againstFile = args[againstIndex + 1];

  const documentText = (documentPath === '-' ? readFileSync(0, 'utf8') : readFileSync(documentPath, 'utf8')).replace(/^\uFEFF/, '');
  const document = JSON.parse(documentText);
  const schema = schemas.get(againstFile);
  if (!schema) {
    console.error(`unknown schema '${againstFile}'`);
    process.exit(1);
  }

  const errors = [];
  validate(document, schema, againstFile, '$', errors);

  if (errors.length === 0) {
    console.log(`\n  OK   ${documentPath} conforms to ${againstFile}`);
  } else {
    failures += 1;
    console.log(`\n  FAIL ${documentPath} does not conform to ${againstFile}`);
    errors.forEach((error) => console.log(`         ${error}`));
  }
}

process.exit(failures === 0 ? 0 : 1);
