declare module "vitest" {
  export function describe(name: string, run: () => void): void;
  export function it(name: string, run: () => void | Promise<void>): void;
  export function expect<T>(actual: T): {
    toBe(expected: unknown): void;
    toMatchObject(expected: Record<string, unknown>): void;
  };
}
