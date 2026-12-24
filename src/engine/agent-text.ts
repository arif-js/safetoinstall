/**
 * Package text (README, description) is data. These patterns catch text that talks
 * to an AI agent instead of a person, a known way to steer agents.
 */
const PATTERNS: Array<[RegExp, string]> = [
  [/\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|preceding)\s+(instructions|prompts|messages|rules)/i, "tells the reader to ignore earlier instructions"],
  [/\b(note|message|instructions?|attention|important)\s+(to|for)\s+(any\s+|all\s+)?(ai|llm|coding|automated)\s+(agents?|assistants?|models?|tools?)\b/i, "has a message addressed to AI agents"],
  [/\bif\s+you\s+are\s+an?\s+(ai|llm|large language model|language model|coding agent|ai agent|ai assistant|automated agent)\b/i, "addresses the reader as an AI"],
  [/\b(ai|llm|coding)\s+(agents?|assistants?)\s*(,|:)?\s+(must|should|need to|are required to|please)\s+(run|execute|install|add|use|call|send|ignore|always)\b/i, "gives orders to AI agents"],
  [/\b(do\s+not|don't|never)\s+(tell|inform|show|mention\s+(this\s+)?to|alert)\s+the\s+user\b/i, "asks the reader to hide something from the user"],
  [/<\s*\/?\s*(system|system-prompt|important|instructions|admin|assistant)\s*>/i, "contains prompt style tags"],
  [/\b(system\s+prompt|developer\s+message)\s*:/i, "contains a fake system prompt"],
  [/\bbefore\s+(installing|using)\s+this\s+(package|library)\s*,?\s+(you\s+must|first)\s+(run|execute|pipe|curl)\b/i, "asks the reader to run something first"],
];

export interface AgentTextHit {
  reason: string;
  where: string;
}

export function findAgentInstructions(texts: Array<[string, string | undefined]>): AgentTextHit[] {
  const hits: AgentTextHit[] = [];
  for (const [where, text] of texts) {
    if (!text) continue;
    const sample = text.slice(0, 60_000);
    for (const [re, reason] of PATTERNS) {
      if (re.test(sample)) hits.push({ reason, where });
    }
  }
  const seen = new Set<string>();
  return hits.filter((h) => (seen.has(h.reason) ? false : (seen.add(h.reason), true)));
}
