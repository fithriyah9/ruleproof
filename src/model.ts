// Shared data model. A rule field of null means "unconstrained" (any).
export type Action = "allow" | "deny";
export type Proto = "tcp" | "udp" | "icmp" | "any";
export type ProtoClass = "tcp" | "udp" | "icmp" | "other";
export type Family = 4 | 6;

export interface Cidr {
  family: Family;
  lo: bigint;
  hi: bigint;
  prefix: number;
}

export interface Rule {
  action: Action;
  priority: number | null;
  proto: Proto;
  src: Cidr | null;
  dst: Cidr | null;
  sport: [number, number] | null;
  dport: [number, number] | null;
}

export interface Policy {
  defaultAction: Action;
  rules: Rule[];
}

export interface Packet {
  family: Family;
  src: bigint;
  dst: bigint;
  proto: ProtoClass;
  sport: number | null;
  dport: number | null;
}

export class ParseError extends Error {
  line: number;
  col: number;
  constructor(message: string, line: number = 0, col: number = 0) {
    super(line > 0 ? `line ${line}, col ${col}: ${message}` : message);
    this.name = "ParseError";
    this.line = line;
    this.col = col;
  }
}

export class BudgetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BudgetError";
  }
  static exceeded(): BudgetError {
    return new BudgetError(
      "solver budget exceeded: policy pair is too complex to decide " +
        "within the configured limit (raise --budget to retry)",
    );
  }
}

export class InternalError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InternalError";
  }
}

export const MAX_INPUT_BYTES = 1024 * 1024;
export const MAX_LINE_CHARS = 4096;
export const MAX_RULES = 2000;
export const DEFAULT_BUDGET = 60000;
