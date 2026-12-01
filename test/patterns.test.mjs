import test from "node:test";
import assert from "node:assert/strict";

import {
  classifyEmail,
  maskLastName,
  normalizeDomain,
  normalizePersonName,
} from "../src/domain/emailClassify.mjs";
import {
  computeEmailConfidence,
  generateEmailCandidates,
  inferCompanyPattern,
} from "../src/discovery/patterns.mjs";

test("normalizeDomain and classifyEmail separate business vs personal vs disposable vs role", () => {
  assert.equal(normalizeDomain("https://www.Qcells.com/about?x=1"), "qcells.com");
  assert.equal(normalizeDomain("user@mail.Stripe.com"), "mail.stripe.com");

  const corp = classifyEmail("Jaspreet.Singh@qcells.com");
  assert.equal(corp.free_domain, false);
  assert.equal(corp.domain_type, "business");
  assert.equal(corp.email_md5.length, 32);
  assert.equal(corp.email_sha256.length, 64);

  const personal = classifyEmail("dev.person@gmail.com");
  assert.equal(personal.free_domain, true);
  assert.equal(personal.domain_type, "personal");

  const disp = classifyEmail("temp@mailinator.com");
  assert.equal(disp.is_disposable, true);
  assert.equal(disp.domain_type, "disposable");

  const role = classifyEmail("support@acme.io");
  assert.equal(role.is_role, true);
});

test("normalizePersonName handles honorifics, suffixes, nicknames, and diacritics", () => {
  const n = normalizePersonName({ fullName: "Dr. José García Jr." });
  assert.equal(n.first, "jose");
  assert.equal(n.last, "garcia");
  assert.equal(n.f, "j");
  assert.equal(n.l, "g");
  assert.equal(maskLastName("Singh"), "S----");

  const nick = normalizePersonName({ fullName: "Dhruvkumar (dhruv) Patel" });
  assert.equal(nick.first, "dhruvkumar");
  assert.equal(nick.last, "patel");
  assert.equal(nick.displayFull, "Dhruvkumar Patel");
});

test("inferCompanyPattern detects pattern from verified samples and prioritizes candidate generation", () => {
  const inferred = inferCompanyPattern([
    { firstName: "Jaspreet", lastName: "Singh", email: "jsingh@acme.com", verified: true },
    { firstName: "Mihir", lastName: "Amin", email: "mamin@acme.com", verified: true },
    { firstName: "Sara", lastName: "Lee", email: "sara.lee@acme.com", verified: false },
  ]);

  assert.equal(inferred.pattern, "{f}{last}");
  assert.ok(inferred.confidence > 0.7);
  assert.equal(inferred.sampleCount, 3);

  const candidates = generateEmailCandidates({
    firstName: "Aarav",
    lastName: "Patel",
    domain: "acme.com",
    knownPattern: inferred.pattern,
    patternConfidence: inferred.confidence,
    maxCandidates: 5,
  });

  assert.equal(candidates[0].email, "apatel@acme.com");
  assert.equal(candidates[0].isKnownPatternMatch, true);
  assert.equal(new Set(candidates.map((c) => c.email)).size, candidates.length);
});

test("computeEmailConfidence scores verified vs catch-all vs bounced honestly", () => {
  const verified = computeEmailConfidence({
    smtpOutcome: "accepted",
    isCatchAll: false,
    hasMx: true,
    isKnownPatternMatch: true,
  });
  const catchAll = computeEmailConfidence({
    smtpOutcome: "accepted",
    isCatchAll: true,
    hasMx: true,
    isKnownPatternMatch: true,
    patternConfidence: 0.8,
  });
  const bounced = computeEmailConfidence({
    smtpOutcome: "rejected_user_unknown",
    isCatchAll: false,
    hasMx: true,
  });

  assert.ok(verified >= 0.95);
  assert.ok(catchAll >= 0.6 && catchAll < 0.9);
  assert.equal(bounced, 0.05);
});
