import {
  countDistinctPayloadMatches,
  hasPathTraversal,
  isLoginPath,
  isScannerUserAgent,
  isSensitivePath,
  urlDecodeOnce,
} from "./patterns.js";
import {
  awardWithCooldown,
  createIdentityRecord,
  currentScore,
  isBlocked,
  isTrapped,
  pruneIdentityRecord,
} from "./state.js";
import type {
  Action,
  Config,
  EvalInput,
  EvalResult,
  IdentityRecord,
} from "./types.js";

export const BLOCK_TTL_MS = 24 * 60 * 60 * 1000;

export function evaluateRequestOnRecord(
  cfg: Config,
  existing: IdentityRecord | null,
  input: EvalInput,
  nowMs: number
): { result: EvalResult; record: IdentityRecord; ttlSecs: number } {
  const windowMs = cfg.scoring.windowSecs * 1000;
  const trapTtlMs = cfg.scoring.trapTtlSecs * 1000;

  const decodedPath = urlDecodeOnce(input.path, false);
  const decodedQuery = urlDecodeOnce(input.query, true);
  const decodedBody = input.bodyPreview
    ? urlDecodeOnce(input.bodyPreview, true)
    : "";

  const pathLower = decodedPath.toLowerCase();
  const isHoneypot =
    input.forceHoneypot ||
    cfg.honeypot.paths.some((hp) => {
      const hpLower = hp.toLowerCase();
      return pathLower === hpLower || pathLower.startsWith(`${hpLower}/`);
    });

  const combinedForPatterns = `${decodedPath} ${decodedQuery} ${decodedBody}`;
  const patternHits = countDistinctPayloadMatches(combinedForPatterns);
  const traversal = hasPathTraversal(`${decodedPath}?${decodedQuery}`);
  const scannerUa = isScannerUserAgent(input.userAgent);
  const missingUa = input.userAgent.trim().length === 0;
  const sensitive = isSensitivePath(decodedPath);
  const loginPost =
    input.method.toUpperCase() === "POST" && isLoginPath(decodedPath);

  const rec = existing ?? createIdentityRecord(nowMs);
  rec.lastSeenMs = nowMs;
  pruneIdentityRecord(rec, nowMs, windowMs);
  rec.totalRequests += 1;
  rec.requestTimestampsMs.push(nowMs);

  const computeTtlSecs = (): number => {
    let maxSecs = cfg.scoring.windowSecs;
    if (rec.trappedUntilMs !== null && rec.trappedUntilMs > nowMs) {
      maxSecs = Math.max(
        maxSecs,
        Math.ceil((rec.trappedUntilMs - nowMs) / 1000)
      );
    }
    if (rec.blockedUntilMs !== null && rec.blockedUntilMs > nowMs) {
      maxSecs = Math.max(
        maxSecs,
        Math.ceil((rec.blockedUntilMs - nowMs) / 1000)
      );
    }
    return maxSecs;
  };

  if (isBlocked(rec, nowMs)) {
    return {
      record: rec,
      ttlSecs: computeTtlSecs(),
      result: {
        action: cfg.mode === "enforce" ? "blocked" : "allow",
        rawAction: "blocked",
        totalScore: currentScore(rec),
        triggeredRules: ["blocked"],
        enteredTrapNow: false,
        alreadyTrapped: false,
        strongPoints: 0,
      },
    };
  }

  const wasTrapped = isTrapped(rec, nowMs);
  const triggered: string[] = [];

  if (input.canaryDetected) {
    rec.scoreEvents.push({
      ruleId: "canary_used",
      points: 100,
      atMs: nowMs,
    });
    triggered.push("canary_used");
    if (cfg.mode === "enforce") {
      rec.blockedUntilMs = nowMs + BLOCK_TTL_MS;
    }
    return {
      record: rec,
      ttlSecs: computeTtlSecs(),
      result: {
        action: cfg.mode === "enforce" ? "blocked" : "allow",
        rawAction: "blocked",
        totalScore: currentScore(rec),
        triggeredRules: triggered,
        enteredTrapNow: false,
        alreadyTrapped: wasTrapped,
        strongPoints: 100,
      },
    };
  }

  if (wasTrapped) {
    return {
      record: rec,
      ttlSecs: computeTtlSecs(),
      result: {
        action: cfg.mode === "enforce" ? "trap" : "allow",
        rawAction: "trap",
        totalScore: currentScore(rec),
        triggeredRules: triggered,
        enteredTrapNow: false,
        alreadyTrapped: true,
        strongPoints: 0,
      },
    };
  }

  let strongPoints = 0;
  if (isHoneypot) {
    strongPoints += 100;
    rec.scoreEvents.push({
      ruleId: "honeypot_path",
      points: 100,
      atMs: nowMs,
    });
    triggered.push("honeypot_path");
  }

  if (patternHits > 0) {
    const pts = Math.min(patternHits * 25, 50);
    strongPoints += pts;
    rec.scoreEvents.push({
      ruleId: "payload_pattern",
      points: pts,
      atMs: nowMs,
    });
    triggered.push("payload_pattern");
  }

  if (traversal) {
    strongPoints += 40;
    rec.scoreEvents.push({
      ruleId: "path_traversal",
      points: 40,
      atMs: nowMs,
    });
    triggered.push("path_traversal");
  }

  if (sensitive) {
    rec.sensitivePaths[pathLower] = nowMs;
    if (
      Object.keys(rec.sensitivePaths).length >= 5 &&
      awardWithCooldown(rec, "sensitive_enumeration", nowMs, 60_000)
    ) {
      rec.scoreEvents.push({
        ruleId: "sensitive_enumeration",
        points: 30,
        atMs: nowMs,
      });
      triggered.push("sensitive_enumeration");
    }
  }

  if (loginPost) {
    rec.loginPostTimestampsMs.push(nowMs);
    if (
      rec.loginPostTimestampsMs.length >= 10 &&
      awardWithCooldown(rec, "auth_bruteforce", nowMs, 60_000)
    ) {
      rec.scoreEvents.push({
        ruleId: "auth_bruteforce",
        points: 40,
        atMs: nowMs,
      });
      triggered.push("auth_bruteforce");
    }
  }

  if (
    rec.requestTimestampsMs.length > 120 &&
    awardWithCooldown(rec, "high_rate", nowMs, 60_000)
  ) {
    rec.scoreEvents.push({
      ruleId: "high_rate",
      points: 20,
      atMs: nowMs,
    });
    triggered.push("high_rate");
  }

  if (missingUa) {
    rec.scoreEvents.push({
      ruleId: "missing_user_agent",
      points: 5,
      atMs: nowMs,
    });
    triggered.push("missing_user_agent");
  }

  if (scannerUa) {
    rec.scoreEvents.push({
      ruleId: "scanner_user_agent",
      points: 30,
      atMs: nowMs,
    });
    triggered.push("scanner_user_agent");
  }

  const totalScore = currentScore(rec);
  let enteredTrapNow = false;
  let rawAction: Action;

  if (totalScore >= cfg.scoring.trapThreshold) {
    if (cfg.mode === "enforce") {
      rec.trappedUntilMs = nowMs + trapTtlMs;
      enteredTrapNow = true;
    }
    rawAction = "trap";
  } else if (totalScore >= cfg.scoring.tarpitThreshold) {
    rawAction = "tarpit";
  } else {
    rawAction = "allow";
  }

  const action: Action = cfg.mode === "enforce" ? rawAction : "allow";

  return {
    record: rec,
    ttlSecs: computeTtlSecs(),
    result: {
      action,
      rawAction,
      totalScore,
      triggeredRules: triggered,
      enteredTrapNow,
      alreadyTrapped: false,
      strongPoints,
    },
  };
}
