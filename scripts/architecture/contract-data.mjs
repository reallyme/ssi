// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

import { isProxy } from "node:util/types";

// Snapshot only own enumerable data. Otherwise a getter or toJSON hook can
// change the bytes between descriptor validation and signing. Both contracts
// have fewer than 16 combined message and list levels.
export function contractData(value, invalid, depth = 0) {
  if (value === null || ["string", "boolean", "number"].includes(typeof value)) return value;
  if (typeof value !== "object" || depth >= 16 || isProxy(value)) return invalid();

  const read = (key) => {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field?.enumerable || !Object.hasOwn(field, "value")) return invalid();
    return contractData(field.value, invalid, depth + 1);
  };
  const keys = Reflect.ownKeys(value);
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || keys.length !== value.length + 1) return invalid();
    const items = [];
    for (let index = 0; index < value.length; index += 1) items.push(read(String(index)));
    return items;
  }
  if (Object.getPrototypeOf(value) !== Object.prototype) return invalid();
  return Object.fromEntries(keys.map((key) => {
    if (typeof key !== "string" || key === "toJSON") return invalid();
    return [key, read(key)];
  }));
}
