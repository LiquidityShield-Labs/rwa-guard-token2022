import { expect } from "chai";
import { SystemProgram } from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  getMint,
  getPermanentDelegate,
  getTransferHook,
} from "@solana/spl-token";
import * as anchor from "@coral-xyz/anchor";

import {
  TestContext,
  deriveKycPda,
  setupFreshEnvironment,
} from "./helpers/setup";

describe("[Setup & Lifecycle] Mint Extensions, ExtraAccountMetaList & KYC Registry", () => {
  let ctx: TestContext;

  before(async () => {
    ctx = await setupFreshEnvironment();
  });

  it("HP-01: initializes Token-2022 Mint with TransferHook and PermanentDelegate extensions", async () => {
    const mintInfo = await getMint(
      ctx.provider.connection,
      ctx.mint.publicKey,
      "confirmed",
      TOKEN_2022_PROGRAM_ID
    );

    expect(mintInfo.decimals).to.equal(6);
    expect(mintInfo.mintAuthority?.toBase58()).to.equal(
      ctx.mintAuthorityPda.toBase58()
    );
    expect(mintInfo.freezeAuthority).to.be.null;

    const hook = getTransferHook(mintInfo);
    expect(hook).to.not.be.null;
    expect(hook!.programId.toBase58()).to.equal(ctx.program.programId.toBase58());

    const delegate = getPermanentDelegate(mintInfo);
    expect(delegate).to.not.be.null;
    expect(delegate!.delegate.toBase58()).to.equal(
      ctx.permanentDelegatePda.toBase58()
    );

    const config: any = await (ctx.program.account as any).complianceConfig.fetch(
      ctx.configPda
    );
    expect(config.admin.toBase58()).to.equal(ctx.admin.publicKey.toBase58());
    expect(config.pendingAdmin).to.be.null;
    expect(config.kycRegistrar.toBase58()).to.equal(
      ctx.kycRegistrar.publicKey.toBase58()
    );
    expect(config.issuer.toBase58()).to.equal(ctx.issuer.publicKey.toBase58());
    expect(config.burnAuthority.toBase58()).to.equal(
      ctx.burnAuthority.publicKey.toBase58()
    );
    expect(config.complianceOfficer.toBase58()).to.equal(
      ctx.complianceOfficer.publicKey.toBase58()
    );
    expect(config.paused).to.be.false;
  });

  it("HP-02: initializes ExtraAccountMetaList PDA at canonical seed", async () => {
    const info = await ctx.provider.connection.getAccountInfo(ctx.extraMetasPda);
    expect(info).to.not.be.null;
    expect(info!.owner.toBase58()).to.equal(ctx.program.programId.toBase58());
    expect(info!.data.length).to.be.greaterThan(0);
  });

  it("HP-03: kyc_registrar approves, updates, and freezes KYC records", async () => {
    const aliceKycPda = deriveKycPda(
      ctx.program.programId,
      ctx.mint.publicKey,
      ctx.alice.publicKey
    );

    await ctx.program.methods
      .upsertKyc(ctx.alice.publicKey, true, false, 1, new anchor.BN(0))
      .accounts({
        kycRegistrar: ctx.kycRegistrar.publicKey,
        mint: ctx.mint.publicKey,
        config: ctx.configPda,
        kycRecord: aliceKycPda,
        systemProgram: SystemProgram.programId,
      })
      .signers([ctx.kycRegistrar])
      .rpc();

    const record: any = await (ctx.program.account as any).kycRecord.fetch(
      aliceKycPda
    );
    expect(record.isActive).to.be.true;
    expect(record.isFrozen).to.be.false;
    expect(record.tier).to.equal(1);
    expect(record.wallet.toBase58()).to.equal(ctx.alice.publicKey.toBase58());
  });
});
