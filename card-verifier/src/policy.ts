// SPDX-License-Identifier: Apache-2.0
// Field-definition evaluation (card_validation Stage 5 step 24). Presses carry `field_definitions` and do not evaluate them (PCF 4.8), so the verifier does.
// Only the types whose validation options card_protocol_spec.md names are evaluated: text (regex), integer and number (min, max), boolean, base64url, date and timestamp (min, max).
// A card may carry fields the policy does not declare (the schema is a floor), and those are not judged.
import { isLinearTimeRegex, safeRegexTest, type MatchBudget } from '../../press-core/src/index.js';
/** C6: a longer value is not matched at all (a backtracking engine runs on it) */
const MAX_VALUE_LENGTH = 4096;
/** C6 (code review 3): all matching for one card draws on one budget of automaton steps (about 100 ms) */
export const CARD_MATCH_BUDGET = 2_000_000;
const B64U = /^[A-Za-z0-9_-]*$/;
type Def = { name?: unknown; type?: unknown; required?: unknown; regex?: unknown; min?: unknown; max?: unknown };

export function checkFieldDefinitions(defs: unknown[] | undefined, fields: Record<string, unknown>): string[] {
  const failed: string[] = [];
  const budget: MatchBudget = { left: CARD_MATCH_BUDGET };
  for (const raw of defs ?? []) {
    if (!raw || typeof raw !== 'object') continue;
    const d = raw as Def; const name = typeof d.name === 'string' ? d.name : null; if (!name) continue;
    const present = Object.prototype.hasOwnProperty.call(fields, name);
    if (!present) { if (d.required === true) failed.push('FIELD_REQUIRED:' + name); continue; }
    const v = fields[name];
    const bad = () => failed.push('FIELD_INVALID:' + name);
    switch (d.type) {
      case 'text':
        if (typeof v !== 'string' || v.length > MAX_VALUE_LENGTH) bad();
        else if (typeof d.regex === 'string') {
          // C6: only a pattern a linear-time engine could run; anything else, or one that does not compile, is a policy failure and is never run
          if (!isLinearTimeRegex(d.regex)) failed.push('FIELD_REGEX_UNSAFE:' + name);
          else { let ok = false; try { ok = safeRegexTest(d.regex, v, undefined, budget); } catch (e) { if (budget.left < 0) { failed.push('FIELD_BUDGET_EXCEEDED'); return failed; } failed.push('FIELD_REGEX_UNSAFE:' + name); continue; } if (!ok) bad(); }
        }
        break;
      case 'integer': if (typeof v !== 'number' || !Number.isInteger(v) || range(v, d)) bad(); break;
      case 'number': if (typeof v !== 'number' || range(v, d)) bad(); break;
      case 'boolean': if (typeof v !== 'boolean') bad(); break;
      case 'base64url': if (typeof v !== 'string' || !B64U.test(v)) bad(); break;
      case 'date': case 'timestamp': if (typeof v !== 'string' || range(v, d)) bad(); break;
      default: break;     // other types are not evaluated here
    }
  }
  return failed;
}
const range = (v: number | string, d: Def): boolean => (d.min !== undefined && (v as number) < (d.min as number)) || (d.max !== undefined && (v as number) > (d.max as number));
