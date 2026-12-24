import * as anchor from "@coral-xyz/anchor";
import {
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SystemProgram,
  Transaction,
} from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";

export const CONFIG_SEED = Buffer.from("config");
export const KYC_SEED = Buffer.from("kyc");
export const MINT_AUTHORITY_SEED = Buffer.from("mint-authority");
export const PERMANENT_DELEGATE_SEED = Buffer.from("permanent-delegate");
export const EXTRA_ACCOUNT_METAS_SEED = Buffer.from("extra-account-metas");

export interface TestContext {
  provider: anchor.AnchorProvider;
  program: anchor.Program;
  mint: Keypair;
  admin: Keypair;
  kycRegistrar: Keypair;
  issuer: Keypair;
  burnAuthority: Keypair;
  complianceOfficer: Keypair;
  alice: Keypair;
  bob: Keypair;
  charlie: Keypair;
  recoveryVault: Keypair;
  configPda: PublicKey;
  mintAuthorityPda: PublicKey;
  permanentDelegatePda: PublicKey;
  extraMetasPda: PublicKey;
}

export function derivePdas(programId: PublicKey, mint: PublicKey) {
  const [configPda] = PublicKey.findProgramAddressSync(
    [CONFIG_SEED, mint.toBuffer()],
    programId
  );
  const [mintAuthorityPda] = PublicKey.findProgramAddressSync(
    [MINT_AUTHORITY_SEED, mint.toBuffer()],
    programId
  );
  const [permanentDelegatePda] = PublicKey.findProgramAddressSync(
    [PERMANENT_DELEGATE_SEED, mint.toBuffer()],
    programId
  );
  const [extraMetasPda] = PublicKey.findProgramAddressSync(
    [EXTRA_ACCOUNT_METAS_SEED, mint.toBuffer()],
    programId
  );
  return { configPda, mintAuthorityPda, permanentDelegatePda, extraMetasPda };
}

export function deriveKycPda(
  programId: PublicKey,
  mint: PublicKey,
  wallet: PublicKey
): PublicKey {
  const [pda] = PublicKey.findProgramAddressSync(
    [KYC_SEED, mint.toBuffer(), wallet.toBuffer()],
    programId
  );
  return pda;
}

export async function airdropAll(
  provider: anchor.AnchorProvider,
  wallets: Keypair[],
  sol = 5
): Promise<void> {
  await Promise.all(
    wallets.map(async (kp) => {
      const sig = await provider.connection.requestAirdrop(
        kp.publicKey,
        sol * LAMPORTS_PER_SOL
      );
      const latest = await provider.connection.getLatestBlockhash();
      await provider.connection.confirmTransaction({ signature: sig, ...latest });
    })
  );
}

export async function createToken2022Ata(
  provider: anchor.AnchorProvider,
  payer: Keypair,
  mint: PublicKey,
  owner: PublicKey
): Promise<PublicKey> {
  const ata = getAssociatedTokenAddressSync(
    mint,
    owner,
    false,
    TOKEN_2022_PROGRAM_ID,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  const ix = createAssociatedTokenAccountInstruction(
    payer.publicKey,
    ata,
    owner,
    mint,
    TOKEN_2022_PROGRAM_ID,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  const tx = new Transaction().add(ix);
  await provider.sendAndConfirm(tx, [payer]);
  return ata;
}

export async function setupFreshEnvironment(): Promise<TestContext> {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program = anchor.workspace.RwaGuard as anchor.Program;

  const mint = Keypair.generate();
  const admin = Keypair.generate();
  const kycRegistrar = Keypair.generate();
  const issuer = Keypair.generate();
  const burnAuthority = Keypair.generate();
  const complianceOfficer = Keypair.generate();
  const alice = Keypair.generate();
  const bob = Keypair.generate();
  const charlie = Keypair.generate();
  const recoveryVault = Keypair.generate();

  await airdropAll(provider, [
    admin,
    kycRegistrar,
    issuer,
    burnAuthority,
    complianceOfficer,
    alice,
    bob,
    charlie,
    recoveryVault,
  ]);

  const { configPda, mintAuthorityPda, permanentDelegatePda, extraMetasPda } =
    derivePdas(program.programId, mint.publicKey);

  // Initialize Mint + ComplianceConfig
  await program.methods
    .initializeMint({
      decimals: 6,
      kycRegistrar: kycRegistrar.publicKey,
      issuer: issuer.publicKey,
      burnAuthority: burnAuthority.publicKey,
      complianceOfficer: complianceOfficer.publicKey,
    })
    .accounts({
      admin: admin.publicKey,
      mint: mint.publicKey,
      config: configPda,
      mintAuthority: mintAuthorityPda,
      permanentDelegate: permanentDelegatePda,
      tokenProgram: TOKEN_2022_PROGRAM_ID,
      systemProgram: SystemProgram.programId,
    })
    .signers([admin, mint])
    .rpc();

  // Initialize ExtraAccountMetaList PDA
  await program.methods
    .initializeExtraAccountMetaList()
    .accounts({
      admin: admin.publicKey,
      mint: mint.publicKey,
      config: configPda,
      extraAccountMetaList: extraMetasPda,
      systemProgram: SystemProgram.programId,
    })
    .signers([admin])
    .rpc();

  return {
    provider,
    program,
    mint,
    admin,
    kycRegistrar,
    issuer,
    burnAuthority,
    complianceOfficer,
    alice,
    bob,
    charlie,
    recoveryVault,
    configPda,
    mintAuthorityPda,
    permanentDelegatePda,
    extraMetasPda,
  };
}
