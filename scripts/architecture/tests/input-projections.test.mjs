// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { evidenceReport, trustListInput } from "../../input-projections.mjs";

function descriptor() {
  return { file: [{
    name: "identity/native/v1/trust_list_input.proto", package: "identity.native.v1",
    messageType: [{ name: "TslRawName", field: [
      { name: "language", type: "TYPE_STRING", proto3Optional: true, label: "LABEL_OPTIONAL",
        options: { debugRedact: true, "[identity.native.v1.xml_name]": "@lang",
          "[identity.native.v1.xml_alias]": "@xml:lang" } },
      { name: "names", type: "TYPE_STRING", label: "LABEL_REPEATED",
        options: { debugRedact: true, "[identity.native.v1.xml_name]": "Name" } },
    ] }],
  }] };
}

test("trust list inputs preserve aliases, optional values and guarded repeated text", () => {
  const source = trustListInput(descriptor());
  assert.match(source, /rename = "@lang", alias = "@xml:lang"/u);
  assert.match(source, /struct GuardedXmlText\(reallyme_ssi_proto::GuardedJsonString\)/u);
  assert.match(source, /Zeroize, ZeroizeOnDrop/u);
  assert.match(source, /language: Option<GuardedXmlText>/u);
  assert.match(source, /rename = "Name", default/u);
  assert.match(source, /names: Vec<GuardedXmlText>/u);
  assert.doesNotMatch(source, /\b(?:pub|Serialize|Debug|String)\b/u);
});

test("ambiguous labels, loss of presence, exposed text and foreign XML types fail closed", () => {
  for (const mutate of [
    (field) => { field.options.debugRedact = false; },
    (field) => { field.options["[identity.native.v1.xml_alias]"] = "Name"; },
    (field) => { field.options["[identity.native.v1.xml_name]"] = 'x")]'; },
    (field) => { field.proto3Optional = false; },
    (field) => { field.type = "TYPE_MESSAGE"; field.typeName = ".other.Name"; },
    (field) => { field.options["[identity.native.v1.xml_discard]"] = true; },
  ]) {
    const input = descriptor();
    mutate(input.file[0].messageType[0].field[0]);
    assert.throws(() => trustListInput(input), TypeError);
  }
});

test("model evidence is output-only and preserves numeric fields and borrowed labels", () => {
  const field = (name, type) => ({ name, type, label: "LABEL_OPTIONAL", options: { debugRedact: true } });
  const fields = [field("label", "TYPE_STRING"), field("max_bytes", "TYPE_UINT64")];
  const descriptor = { file: [{
    name: "identity/native/v1/mdoc_evidence.proto", package: "identity.native.v1",
    messageType: [{ name: "ReportEvidence", field: fields }],
  }] };
  const source = evidenceReport(descriptor);
  assert.match(source, /label: &'static str/u);
  assert.match(source, /max_bytes: usize/u);
  assert.doesNotMatch(source, /\b(?:pub|Deserialize)\b/u);
  fields[1].options["[identity.native.v1.evidence_owned]"] = true;
  assert.throws(() => evidenceReport(descriptor), TypeError);
  fields.push(field("payload", "TYPE_BYTES"));
  delete fields[1].options["[identity.native.v1.evidence_owned]"];
  assert.throws(() => evidenceReport(descriptor), TypeError);
});
