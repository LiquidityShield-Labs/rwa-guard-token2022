import { Keypair, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  createTransferCheckedInstruction,
  createTransferCheckedWithTransferHookInstruction,
} from "@solana/spl-token";
import * as anchor from "@coral-xyz/anchor";

import {
  TestContext,
  createToken2022Ata,
  deriveKycPda,
  derivePdas,
  setupFreshEnvironment,
} from "./helpers/setup";
import { expectRevert } from "./helpers/assertions";

describe("[Security & Adversarial] Spoofing, Privilege Escalation, Boundaries & Guards", () => {
  let ctx: TestContext;
  let aliceAta: PublicKey;
  let bobAta: PublicKey;
  let charlieAta: PublicKey;
  let recoveryAta: PublicKey;

  before(async () => {
    ctx = await setupFreshEnvironment();

    // Approve Alice, Bob, and Recovery Vault (leave Charlie unverified)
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
    charlieAta = await createToken2022Ata(
      ctx.provider,
      ctx.admin,
      ctx.mint.publicKey,
      ctx.charlie.publicKey
    );
    recoveryAta = await createToken2022Ata(
      ctx.provider,
      ctx.admin,
      ctx.mint.publicKey,
      ctx.recoveryVault.publicKey
    );

    // Seed Alice with 1,000,000 tokens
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
  });

  it("NEG-01: rejects transfer to unverified recipient (no KycRecord)", async () => {
    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      charlieAta,
      ctx.alice.publicKey,
      10_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );
    await expectRevert(
      ctx.provider.sendAndConfirm(new Transaction().add(ix), [ctx.alice]),
      ["AccountNotInitialized", "3012"]
    );
  });

  it("NEG-02: rejects transfer to frozen recipient", async () => {
    const bobKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.bob.publicKey
    );
    await ctx.program.methods
      .upsertKyc(ctx.bob.publicKey, true, true, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: bobKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();

    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      bobAta,
      ctx.alice.publicKey,
      10_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );
    await expectRevert(
      ctx.provider.sendAndConfirm(new Transaction().add(ix), [ctx.alice]),
      ["RecipientKycInvalid"]
    );

    // Restore Bob
    await ctx.program.methods
      .upsertKyc(ctx.bob.publicKey, true, false, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: bobKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();
  });

  it("NEG-03: rejects transfer when KYC is expired", async () => {
    const bobKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.bob.publicKey
    );
    await ctx.program.methods
      .upsertKyc(ctx.bob.publicKey, true, false, 1, new anchor.BN(1))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: bobKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();

    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      bobAta,
      ctx.alice.publicKey,
      10_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );
    await expectRevert(
      ctx.provider.sendAndConfirm(new Transaction().add(ix), [ctx.alice]),
      ["KycExpired"]
    );

    // Restore Bob
    await ctx.program.methods
      .upsertKyc(ctx.bob.publicKey, true, false, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: bobKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();
  });

  it("NEG-04: rejects transfer while global pause is active", async () => {
    await ctx.program.methods
      .setPaused(true)
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();

    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      bobAta,
      ctx.alice.publicKey,
      10_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );
    await expectRevert(
      ctx.provider.sendAndConfirm(new Transaction().add(ix), [ctx.alice]),
      ["TransfersPaused"]
    );

    await ctx.program.methods
      .setPaused(false)
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();
  });

  it("NEG-05: rejects direct call to transfer_hook_execute outside Token-2022 CPI", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );
    const bobKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.bob.publicKey
    );

    await expectRevert(
      ctx.program.methods
        .transferHookExecute(new anchor.BN(10_000))
        .accounts({
          sourceToken: aliceAta,
          mint: ctx.mint.publicKey,
          destinationToken: bobAta,
          owner: ctx.alice.publicKey,
          extraAccountMetaList: ctx.extraMetasPda,
          config: ctx.configPda,
          sourceKyc: aliceKyc,
          destinationKyc: bobKyc,
        })
        .rpc(),
      ["NotTransferring"]
    );
  });

  it("NEG-06: rejects spoofed KycRecord PDA (Alice KYC passed for Charlie ATA)", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );

    await expectRevert(
      ctx.program.methods
        .mintToVerified(new anchor.BN(10_000))
        .accounts({
          issuer: ctx.issuer.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          mintAuthority: ctx.mintAuthorityPda,
          recipientTokenAccount: charlieAta,
          recipientKyc: aliceKyc,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .signers([ctx.issuer])
        .rpc(),
      ["ConstraintSeeds", "InvalidKycPda"]
    );
  });

  it("NEG-07: rejects transfer missing ExtraAccountMetaList / hook accounts", async () => {
    const rawIx = createTransferCheckedInstruction(
      aliceAta,
      ctx.mint.publicKey,
      bobAta,
      ctx.alice.publicKey,
      10_000n,
      6,
      [],
      TOKEN_2022_PROGRAM_ID
    );
    await expectRevert(
      ctx.provider.sendAndConfirm(new Transaction().add(rawIx), [ctx.alice]),
      ["NotEnoughAccountKeys", "missing", "custom program error", "failed"]
    );
  });

  it("NEG-08: rejects transfer from a frozen sender", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );
    await ctx.program.methods
      .upsertKyc(ctx.alice.publicKey, true, true, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: aliceKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();

    const ix = await createTransferCheckedWithTransferHookInstruction(
      ctx.provider.connection,
      aliceAta,
      ctx.mint.publicKey,
      bobAta,
      ctx.alice.publicKey,
      10_000n,
      6,
      [],
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );
    await expectRevert(
      ctx.provider.sendAndConfirm(new Transaction().add(ix), [ctx.alice]),
      ["SenderKycInvalid"]
    );

    // Restore Alice
    await ctx.program.methods
      .upsertKyc(ctx.alice.publicKey, true, false, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: aliceKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();
  });

  it("NEG-09: privilege escalation — admin cannot mint_to_verified", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );
    await expectRevert(
      ctx.program.methods
        .mintToVerified(new anchor.BN(10_000))
        .accounts({
          issuer: ctx.admin.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          mintAuthority: ctx.mintAuthorityPda,
          recipientTokenAccount: aliceAta,
          recipientKyc: aliceKyc,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .signers([ctx.admin])
        .rpc(),
      ["UnauthorizedIssuer"]
    );
  });

  it("NEG-10: privilege escalation — issuer cannot call permissioned_burn", async () => {
    await expectRevert(
      ctx.program.methods
        .permissionedBurn(new anchor.BN(10_000))
        .accounts({
          burnAuthority: ctx.issuer.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          permanentDelegate: ctx.permanentDelegatePda,
          fromTokenAccount: aliceAta,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .signers([ctx.issuer])
        .rpc(),
      ["UnauthorizedBurner"]
    );
  });

  it("NEG-11: privilege escalation — burn_authority cannot call regulatory_seize", async () => {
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
    await expectRevert(
      ctx.program.methods
        .regulatorySeize(new anchor.BN(10_000))
        .accounts({
          complianceOfficer: ctx.burnAuthority.publicKey,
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
        .signers([ctx.burnAuthority])
        .rpc(),
      ["UnauthorizedComplianceOfficer"]
    );
  });

  it("NEG-12: issuer cannot mint to a frozen recipient", async () => {
    const bobKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.bob.publicKey
    );
    await ctx.program.methods
      .upsertKyc(ctx.bob.publicKey, true, true, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: bobKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();

    await expectRevert(
      ctx.program.methods
        .mintToVerified(new anchor.BN(10_000))
        .accounts({
          issuer: ctx.issuer.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          mintAuthority: ctx.mintAuthorityPda,
          recipientTokenAccount: bobAta,
          recipientKyc: bobKyc,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .signers([ctx.issuer])
        .rpc(),
      ["RecipientKycInvalid"]
    );

    // Restore Bob
    await ctx.program.methods
      .upsertKyc(ctx.bob.publicKey, true, false, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: bobKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();
  });

  it("NEG-13: regulatory_seize fails if destination recovery vault is frozen or unverified", async () => {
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
      .upsertKyc(ctx.recoveryVault.publicKey, true, true, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: recoveryKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();

    await expectRevert(
      ctx.program.methods
        .regulatorySeize(new anchor.BN(10_000))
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
        .rpc(),
      ["RecoveryVaultKycInvalid"]
    );

    // Restore recovery vault
    await ctx.program.methods
      .upsertKyc(ctx.recoveryVault.publicKey, true, false, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: recoveryKyc,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();
  });

  it("NEG-14: rejects zero-amount operations across mint, burn, and regulatory_seize", async () => {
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

    await expectRevert(
      ctx.program.methods
        .mintToVerified(new anchor.BN(0))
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
        .rpc(),
      ["ZeroAmount"]
    );

    await expectRevert(
      ctx.program.methods
        .permissionedBurn(new anchor.BN(0))
        .accounts({
          burnAuthority: ctx.burnAuthority.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          permanentDelegate: ctx.permanentDelegatePda,
          fromTokenAccount: aliceAta,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .signers([ctx.burnAuthority])
        .rpc(),
      ["ZeroAmount"]
    );

    await expectRevert(
      ctx.program.methods
        .regulatorySeize(new anchor.BN(0))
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
        .rpc(),
      ["ZeroAmount"]
    );
  });

  it("NEG-15: rejects zero/default pubkey on initialize_mint, rotate_roles, propose_admin, and upsert_kyc", async () => {
    const badMint = Keypair.generate();
    const badPdas = derivePdas(ctx.program.programId, badMint.publicKey);

    await expectRevert(
      ctx.program.methods
        .initializeMint({
          decimals: 6,
          kycRegistrar: PublicKey.default,
          issuer: ctx.issuer.publicKey,
          burnAuthority: ctx.burnAuthority.publicKey,
          complianceOfficer: ctx.complianceOfficer.publicKey,
        })
        .accounts({
          admin: ctx.admin.publicKey,
          mint: badMint.publicKey,
          config: badPdas.configPda,
          mintAuthority: badPdas.mintAuthorityPda,
          permanentDelegate: badPdas.permanentDelegatePda,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
          systemProgram: SystemProgram.programId,
        })
        .signers([ctx.admin, badMint])
        .rpc(),
      ["ZeroPubkey"]
    );

    await expectRevert(
      ctx.program.methods
        .rotateRoles({
          newKycRegistrar: null,
          newIssuer: PublicKey.default,
          newBurnAuthority: null,
          newComplianceOfficer: null,
        })
        .accounts({
          admin: ctx.admin.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
        })
        .signers([ctx.admin])
        .rpc(),
      ["ZeroPubkey"]
    );

    await expectRevert(
      ctx.program.methods
        .proposeAdmin(PublicKey.default)
        .accounts({
          admin: ctx.admin.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
        })
        .signers([ctx.admin])
        .rpc(),
      ["ZeroPubkey"]
    );

    const zeroKycPda = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      PublicKey.default
    );
    await expectRevert(
      ctx.program.methods
        .upsertKyc(PublicKey.default, true, false, 1, new anchor.BN(0))
        .accounts({
          kycRegistrar: ctx.kycRegistrar.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          kycRecord: zeroKycPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([ctx.kycRegistrar])
        .rpc(),
      ["ZeroPubkey"]
    );
  });

  it("NEG-16: rejects negative expires_at timestamp on upsert_kyc", async () => {
    const bobKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.bob.publicKey
    );

    await expectRevert(
      ctx.program.methods
        .upsertKyc(ctx.bob.publicKey, true, false, 1, new anchor.BN(-1))
        .accounts({
          kycRegistrar: ctx.kycRegistrar.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          kycRecord: bobKyc,
          systemProgram: SystemProgram.programId,
        })
        .signers([ctx.kycRegistrar])
        .rpc(),
      ["InvalidExpiry"]
    );
  });

  it("NEG-17: rejects accept_admin when no pending admin exists or caller is unauthorized", async () => {
    // 1. No pending admin proposed yet
    await expectRevert(
      ctx.program.methods
        .acceptAdmin()
        .accounts({
          newAdmin: ctx.bob.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
        })
        .signers([ctx.bob])
        .rpc(),
      ["NoPendingAdmin"]
    );

    // 2. Propose Bob, then Alice tries to hijack accept_admin
    await ctx.program.methods
      .proposeAdmin(ctx.bob.publicKey)
      .accounts({
        admin: ctx.admin.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
      })
      .signers([ctx.admin])
      .rpc();

    await expectRevert(
      ctx.program.methods
        .acceptAdmin()
        .accounts({
          newAdmin: ctx.alice.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
        })
        .signers([ctx.alice])
        .rpc(),
      ["PendingAdminMismatch"]
    );
  });

  it("NEG-18: rejects duplicate initialize_extra_account_meta_list (re-initialization protection)", async () => {
    await expectRevert(
      ctx.program.methods
        .initializeExtraAccountMetaList()
        .accounts({
          admin: ctx.admin.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          extraAccountMetaList: ctx.extraMetasPda,
          systemProgram: SystemProgram.programId,
        })
        .signers([ctx.admin])
        .rpc(),
      ["already in use", "0x0"]
    );
  });

  it("NEG-19: privilege escalation — admin cannot call upsert_kyc (kyc_registrar only)", async () => {
    const charlieKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.charlie.publicKey
    );

    await expectRevert(
      ctx.program.methods
        .upsertKyc(ctx.charlie.publicKey, true, false, 1, new anchor.BN(0))
        .accounts({
          kycRegistrar: ctx.admin.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          kycRecord: charlieKyc,
          systemProgram: SystemProgram.programId,
        })
        .signers([ctx.admin])
        .rpc(),
      ["UnauthorizedKycRegistrar"]
    );
  });

  it("NEG-20: rejects regulatory_seize when source and recovery token accounts are identical", async () => {
    const aliceKyc = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );

    await expectRevert(
      ctx.program.methods
        .regulatorySeize(new anchor.BN(10_000))
        .accounts({
          complianceOfficer: ctx.complianceOfficer.publicKey,
          mint: ctx.mint.publicKey,
          config: ctx.configPda,
          mintAuthority: ctx.mintAuthorityPda,
          permanentDelegate: ctx.permanentDelegatePda,
          fromTokenAccount: aliceAta,
          recoveryTokenAccount: aliceAta,
          fromKyc: aliceKyc,
          recoveryKyc: aliceKyc,
          tokenProgram: TOKEN_2022_PROGRAM_ID,
        })
        .signers([ctx.complianceOfficer])
        .rpc(),
      ["SameAccountSeize"]
    );
  });
});
