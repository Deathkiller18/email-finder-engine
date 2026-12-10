const PRO_HOSTS = new Set(["google_workspace", "microsoft_365", "zoho", "proton", "fastmail"]);

/**
 * Multi-signal consensus scorer inspired by OpenLeads' honest tiering + Apollo's confidence model.
 * Combines DNS MX cross-check, SPF/DMARC health, ground-truth OSINT, Gravatar existence,
 * observed sibling patterns, and optional live SMTP + catch-all status.
 *
 * Returns:
 * - `tier`: `"safe" | "risky" | "bad"`
 * - `email_status`: `"verified" | "extrapolated" | "unavailable"`
 * - `email_true_status`: `"Verified" | "Extrapolated" | "Unavailable"`
 * - `score` & `confidence_pct`: calibrated 0–100 integer
 * - `extrapolated_email_confidence`: 0.0–1.0 float (null when verified)
 * - `reasons`: human-readable list of fired signals
 */
export function assessEmailSignals(signals) {
  const s = signals ?? {};
  const reasons = [];

  if (s.disposable) {
    return buildVerdict(0, "bad", "unavailable", ["disposable / throwaway domain"], s);
  }

  if (s.nullMx) {
    return buildVerdict(0, "bad", "unavailable", ["domain publishes Null MX (RFC 7505 — refuses all mail)"], s);
  }

  if (s.mxUnknown && !s.mxExists) {
    if (s.groundtruthExact) {
      return buildVerdict(
        60,
        "risky",
        "extrapolated",
        ["found publicly (ground-truth address)", "DNS lookup failed — re-run to confirm MX"],
        s,
      );
    }
    return buildVerdict(
      30,
      "risky",
      "extrapolated",
      ["couldn't verify MX records (DNS lookup error)"],
      s,
    );
  }

  if (!s.mxExists) {
    return buildVerdict(0, "bad", "unavailable", ["no mail server (no MX record)"], s);
  }

  if (s.disabledAccount) {
    return buildVerdict(
      5,
      "bad",
      "unavailable",
      ["mailbox is disabled or inactive at provider"],
      s,
    );
  }

  if (s.allSmtpBounced) {
    return buildVerdict(
      5,
      "bad",
      "unavailable",
      ["all probed candidate permutations rejected (SMTP 550)"],
      s,
    );
  }

  if (s.providerRejected && !s.smtpVerified && !s.groundtruthExact) {
    return buildVerdict(
      5,
      "bad",
      "unavailable",
      ["provider check confirmed account does not exist"],
      s,
    );
  }

  // Domain infrastructure health.
  let health = 0;
  if ((s.mxResolversOk ?? 0) >= 2) health += 1;
  if (s.mxAgreement) {
    health += 1;
    reasons.push("Google + Cloudflare DoH resolvers agree on MX");
  }
  if (s.spfPresent) {
    health += 1;
    reasons.push("SPF configured");
  }
  if (s.dmarcPresent) {
    health += 1;
    reasons.push(s.dmarcPolicy ? `DMARC configured (p=${s.dmarcPolicy})` : "DMARC configured");
  }
  const healthy = health >= 2;
  const proHost = PRO_HOSTS.has(s.mxProvider);
  const role = Boolean(s.roleAccount);
  const free = Boolean(s.freeProvider);

  if (s.fullInbox) {
    reasons.unshift("mailbox exists, but inbox quota is full (temporarily undeliverable)");
    return buildVerdict(68, "risky", "extrapolated", reasons, s);
  }

  // 1. Ground-truth published/commit exact match -> safe/verified without Port 25.
  if (s.groundtruthExact) {
    reasons.unshift("found publicly (ground-truth address)");
    if (role) reasons.push("published team/role address");
    return buildVerdict(98, "safe", "verified", reasons, { ...s, ignoreRoleDowngrade: true });
  }

  // 2. Live SMTP 250 on non-catch-all server -> safe/verified.
  if (s.smtpVerified && !s.catchAll) {
    reasons.unshift("SMTP-verified mailbox (250 OK, non-catch-all)");
    const score = 90 + (s.mxAgreement ? 4 : 0) + (s.commonPattern ? 3 : 0);
    return buildVerdict(Math.min(99, score + 3), "safe", "verified", reasons, s);
  }

  // 2b. Reacher HTTP provider confirmations (Microsoft 365 SharePoint 403 / Yahoo API) — Port-25-free!
  if (s.microsoft365Verified && !s.catchAll) {
    reasons.unshift("Microsoft 365 SharePoint/OneDrive HTTP 403 confirmed user account");
    return buildVerdict(healthy ? 93 : 90, "safe", "verified", reasons, s);
  }
  if (s.yahooVerified && !s.catchAll) {
    reasons.unshift("Yahoo account validation API confirmed existing mailbox");
    return buildVerdict(91, "safe", "verified", reasons, s);
  }

  const gravatarHit = Boolean(s.gravatarHit);
  const observedPattern = Boolean(s.observedPattern);
  const learnedPattern = Boolean(s.learnedPatternMatch);
  const commonPattern = Boolean(s.commonPattern);

  if (gravatarHit) {
    reasons.unshift("Gravatar profile exists for this exact email");
  }
  if (observedPattern) {
    reasons.unshift("built from a real pattern observed at this domain");
  } else if (learnedPattern) {
    reasons.unshift("matches this domain's learned email pattern");
  }

  // 3. Personal/free mailbox: Gravatar / provider check can confirm; direct verification stays honest `risky` if Port 25 is blocked.
  if (free) {
    if (gravatarHit) {
      return buildVerdict(82, "safe", "verified", [...reasons, "personal mailbox confirmed via Gravatar"], s);
    }
    if (s.directVerify && !s.smtpReachable) {
      return buildVerdict(
        45,
        "risky",
        "extrapolated",
        [...reasons, "personal mailbox on valid MX — Port 25 blocked, cannot verify inbox"],
        s,
      );
    }
    return buildVerdict(10, "bad", "unavailable", ["personal mailbox — cannot guess handle"], s);
  }

  // 4. Corporate domain with strong Port-25-free corroboration -> safe!
  if (gravatarHit && (observedPattern || commonPattern || healthy) && !s.catchAll) {
    const score = observedPattern ? 88 : healthy ? 84 : 80;
    return buildVerdict(score, "safe", "verified", reasons, s);
  }

  if (observedPattern && !s.catchAll) {
    const score = healthy ? 86 : 80;
    // Observed sibling pattern is real evidence -> safe tier, calibrated confidence ~80-86%.
    return buildVerdict(score, "safe", "extrapolated", reasons, s);
  }

  if (learnedPattern && !s.catchAll) {
    reasons.push("learned pattern, not yet independently confirmed");
    return buildVerdict(66, "risky", "extrapolated", reasons, s);
  }

  // 5. Catch-all server: honest risky cap.
  if (s.catchAll) {
    reasons.push("catch-all domain — accepts any address, cannot prove mailbox");
    const score = Math.min(54, 48 + (commonPattern ? 4 : 0) + (gravatarHit ? 4 : 0));
    return buildVerdict(score, "risky", "extrapolated", reasons, s);
  }

  // 6. Port 25 blocked / unreachable -> calibrated MX + pattern + infra score.
  if (s.port25Blocked) {
    reasons.push("outbound Port 25 blocked here — scored on pattern + DNS infra + OSINT");
  } else if (s.smtpReachable) {
    reasons.push("mail server reachable but did not confirm mailbox");
  } else {
    reasons.push("mail server unreachable — scored on pattern + DNS infra");
  }

  let pct = 35;
  if (commonPattern && proHost && healthy) {
    pct = 64;
    reasons.unshift("top corporate pattern on professionally hosted & SPF/DMARC domain");
  } else if (commonPattern && healthy) {
    pct = 54;
    reasons.unshift("top corporate pattern on SPF/DMARC-configured domain");
  } else if (commonPattern) {
    pct = 45;
  }
  if (gravatarHit) pct = Math.min(78, pct + 14);

  return buildVerdict(pct, "risky", "extrapolated", reasons, s);
}

function buildVerdict(rawScore, rawTier, rawStatus, reasons, signals) {
  let score = rawScore;
  let tier = rawTier;
  let status = rawStatus;
  const finalReasons = [...reasons];

  if (signals.roleAccount && !signals.ignoreRoleDowngrade) {
    score = Math.max(0, score - 20);
    finalReasons.push("role/shared mailbox (not an individual)");
    if (tier === "safe") tier = "risky";
    if (status === "verified") status = "extrapolated";
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const emailTrueStatus =
    status === "verified" ? "Verified" : status === "unavailable" ? "Unavailable" : "Extrapolated";

  return {
    score,
    confidence_pct: score,
    tier,
    email_status: status,
    email_true_status: emailTrueStatus,
    extrapolated_email_confidence: status === "verified" ? null : Number((score / 100).toFixed(2)),
    reasons: finalReasons,
  };
}
