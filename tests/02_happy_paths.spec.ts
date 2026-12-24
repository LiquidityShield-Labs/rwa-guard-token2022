import { expect } from "chai";
import { Keypair, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  createTransferCheckedWithTransferHookInstruction,
  getAccount,
  getMint,
} from "@solana/spl-token";
import * as anchor from "@coral-xyz/anchor";

import {
  TestContext,
  createToken2022Ata,
  deriveKycPda,
  setupFreshEnvironment,
} from "./helpers/setup";
import { expectRevert } from "./helpers/assertions";

describe("[Happy Paths] Mint, Compliant Transfer, Burn, Atomic Seize & Two-Step Governance", () => {
  let ctx: TestContext;
  let aliceAta: PublicKey;
  let bobAta: PublicKey;
  let recoveryAta: PublicKey;

  before(async () => {
    ctx = await setupFreshEnvironment();

    // Approve KYC for Alice, Bob, and Recovery Vault
    for (const wallet of [ctx.alice, ctx.bob, ctx.recoveryVault]) {
      const kycPda = deriveKycPda(
        ctx.program.programId,
        ctx.mint.publicKey,
        wallet.publicKey
      );
      await ctx.program.methods
        .upsertKyc(wallet.publicKey, true, false, 1, new anchor.BN(0))
        .accounts({
          kycRegistrar: ctx.kycRegistrar.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          kycRecord: kycPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([ctx.kycRegistrar])
        .rpc();
    }

    aliceAta = await createToken2022Ata(
      ctx.provider,
      ctx.admin,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );
    bobAta = await createToken2022Ata(
      ctx.provider,
      ctx.admin,
      ctx.mint.publicKey,
      ctx.bob.publicKey
    );
    recoveryAta = await createToken2022Ata(
      ctx.provider,
      ctx.admin,
      ctx.mint.publicKey,
      ctx.recoveryVault.publicKey
    );
  });

  it("HP-04: issuer mints tokens to verified Alice", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );

    await ctx.program.methods
      .mintToVerified(new anchor.BN(1_000_000))
      .accounts({
        issuer: ctx.issuer.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        mintAuthority: ctx.mintAuthorityPda,
        recipientTokenAccount: aliceAta,
        recipientKyc: aliceKyc,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
      })
      .signers([ctx.issuer])
      .rpc();

    const acct = await getAccount(
      ctx.provider.connection,
      aliceAta,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(acct.amount).to.equal(1_000_000n);
  });

  it("HP-05: Alice transfers to Bob via Token-2022 transfer_checked + Transfer Hook CPI", async () => {
    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      bobAta,
      ctx.alice.publicKey,
      250_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );

    const tx = new Transaction().add(ix);
    await ctx.provider.sendAndConfirm(tx, [ctx.alice]);

    const bobAcct = await getAccount(
      ctx.provider.connection,
      bobAta,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(bobAcct.amount).to.equal(250_000n);
  });

  it("HP-06: Alice self-transfers to her own ATA cleanly while KYC active", async () => {
    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      aliceAta,
      ctx.alice.publicKey,
      50_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );

    const tx = new Transaction().add(ix);
    await ctx.provider.sendAndConfirm(tx, [ctx.alice]);

    const aliceAcct = await getAccount(
      ctx.provider.connection,
      aliceAta,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(aliceAcct.amount).to.equal(750_000n);
  });

  it("HP-07: burn_authority executes permissioned_burn via Permanent Delegate PDA", async () => {
    await ctx.program.methods
      .permissionedBurn(new anchor.BN(150_000))
      .accounts({
        burnAuthority: ctx.burnAuthority.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        permanentDelegate: ctx.permanentDelegatePda,
        fromTokenAccount: aliceAta,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
      })
      .signers([ctx.burnAuthority])
      .rpc();

    const aliceAcct = await getAccount(
      ctx.provider.connection,
      aliceAta,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(aliceAcct.amount).to.equal(600_000n);

    const mintInfo = await getMint(
      ctx.provider.connection,
      ctx.mint.publicKey,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(mintInfo.supply).to.equal(850_000n);
  });

  it("HP-08: compliance_officer executes atomic regulatory_seize with net-zero supply delta", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );
    const recoveryKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.recoveryVault.publicKey
    );

    await ctx.program.methods
      .regulatorySeize(new anchor.BN(100_000))
      .accounts({
        complianceOfficer: ctx.complianceOfficer.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        mintAuthority: ctx.mintAuthorityPda,
        permanentDelegate: ctx.permanentDelegatePda,
        fromTokenAccount: aliceAta,
        recoveryTokenAccount: recoveryAta,
        fromKyc: aliceKyc,
        recoveryKyc,
        tokenProgram: TOKEN_2022_PROGRAM_ID,
      })
      .signers([ctx.complianceOfficer])
      .rpc();

    const recoveryAcct = await getAccount(
      ctx.provider.connection,
      recoveryAta,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(recoveryAcct.amount).to.equal(100_000n);

    const mintInfo = await getMint(
      ctx.provider.connection,
      ctx.mint.publicKey,
      "processed",
      TOKEN_2022_PROGRAM_ID
    );
    expect(mintInfo.supply).to.equal(850_000n);
  });

  it("HP-09: admin toggles pause/unpause and rotates operational role keys", async () => {
    await ctx.program.methods
      .setPaused(true)
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();

    let cfg: any = await (ctx.program.account as any).complianceConfig.fetch(
      ctx.configPda
    );
    expect(cfg.paused).to.be.true;

    await ctx.program.methods
      .setPaused(false)
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();

    const newBurner = Keypair.generate();
    await ctx.program.methods
      .rotateRoles({
        newKycRegistrar: null,
        newIssuer: null,
        newBurnAuthority: newBurner.publicKey,
        newComplianceOfficer: null,
      })
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();

    cfg = await (ctx.program.account as any).complianceConfig.fetch(
      ctx.configPda
    );
    expect(cfg.paused).to.be.false;
    expect(cfg.burnAuthority.toBase58()).to.equal(
      newBurner.publicKey.toBase58()
    );
  });

  it("HP-10: two-step admin ownership transfer (propose_admin -> accept_admin) revokes old admin", async () => {
    const newAdmin = Keypair.generate();

    await ctx.program.methods
      .proposeAdmin(newAdmin.publicKey)
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();

    let cfg: any = await (ctx.program.account as any).complianceConfig.fetch(
      ctx.configPda
    );
    expect(cfg.pendingAdmin.toBase58()).to.equal(newAdmin.publicKey.toBase58());
    expect(cfg.admin.toBase58()).to.equal(ctx.admin.publicKey.toBase58());

    await ctx.program.methods
      .acceptAdmin()
      .accounts({
        newAdmin: newAdmin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([newAdmin])
      .rpc();

    cfg = await (ctx.program.account as any).complianceConfig.fetch(
      ctx.configPda
    );
    expect(cfg.admin.toBase58()).to.equal(newAdmin.publicKey.toBase58());
    expect(cfg.pendingAdmin).to.be.null;

    // Old admin is immediately revoked
    await expectRevert(
      ctx.program.methods
        .setPaused(true)
        .accounts({
          admin: ctx.admin.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
        })
        .signers([ctx.admin])
        .rpc(),
      ["UnauthorizedAdmin"]
    );
  });
});
