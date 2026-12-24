import { expect } from "chai";

/**
 * Asserts that an async Anchor / Solana transaction rejects with an error
 * containing one of the expected error codes or substrings.
 */
export async function expectRevert(
  promise: Promise<unknown>,
  expectedPatterns: string | string[]
): Promise<void> {
  const patterns = Array.isArray(expectedPatterns)
    ? expectedPatterns
    : [expectedPatterns];

  let caught: unknown = null;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }

  expect(caught, `Expected transaction to revert with [${patterns.join(" | ")}]`).to.not.be.null;

  const message =
    caught instanceof Error
      ? `${caught.message} ${JSON.stringify(caught)}`
      : String(caught);

  const matched = patterns.some((p) =>
    message.toLowerCase().includes(p.toLowerCase())
  );

  expect(
    matched,
    `Expected error matching [${patterns.join(" | ")}], but got:\n${message}`
  ).to.be.true;
}
