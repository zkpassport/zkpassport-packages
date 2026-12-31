import { createMockPassport } from "../../mock-passports"
import {
  getNameCombinations,
  getSanctionsEvmParameterCommitment,
  getSanctionsParameterCommitment,
  processName,
  SanctionsBuilder,
} from "./sanctions"
import { AsyncOrderedMT, poseidon2, TargetExistsError } from "@/merkle-tree"
import { stringToAsciiStringArray } from "@/utils"

const PASSPORTS = {
  john: createMockPassport(),
  mary: createMockPassport({
    firstName: "Mary",
    gender: "F",
    signature: "ecdsa-p256-sha256",
  }),
}

describe("Sanctions", () => {
  test("should get the correct name combinations for passport", () => {
    const passport = PASSPORTS.john
    const nameCombinations = getNameCombinations(passport)
    expect(nameCombinations).toEqual([
      "SMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<",
    ])

    const passport2 = {
      ...passport,
      mrz: "P<ZKRSMITH<<JOHN<MILLER<PETERSON<<<<<<<<<<<<ZP1111111_ZKR951112_M350101_<<<<<<<<<<<<<<<<",
    }
    const nameCombinations2 = getNameCombinations(passport2)
    expect(nameCombinations2).toEqual([
      "SMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<MILLER<PETERSON<<<<<<<<<<<<",
    ])

    const passport3 = {
      ...passport,
      mrz: "P<ZKRSMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<ZP1111111_ZKR951112_M350101_<<<<<<<<<<<<<<<<",
    }
    const nameCombinations3 = getNameCombinations(passport3)
    expect(nameCombinations3).toEqual([
      "SMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
    ])

    const passportFull = {
      ...passport,
      mrz: "P<ZKRSMITH<<JOHN<MILLER<PETERSON<THE<THIRD<EZP1111111_ZKR951112_M350101_<<<<<<<<<<<<<<<<",
    }
    const nameCombinationsFull = getNameCombinations(passportFull)
    expect(nameCombinationsFull).toEqual([
      "SMITH<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<JOHN<MILLER<PETERSON<<<<<<<<<<<<",
    ])

    const passportLongName = {
      ...passport,
      mrz: "P<ZKRSMITH<<SUPERCALIFRAGILISTIC<EXPIALIDOCIZP1111111_ZKR951112_M350101_<<<<<<<<<<<<<<<<",
    }
    const nameCombinationsLongName = getNameCombinations(passportLongName)
    expect(nameCombinationsLongName).toEqual([
      "SMITH<<SUPERCALIFRAGILISTIC<<<<<<<<<<<<",
      "SMITH<<SUPERCALIFRAGILISTIC<EXPIALIDOCI",
      "SMITH<<SUPERCALIFRAGILISTIC<EXPIALIDOCI",
    ])

    const passportLongFirstName = {
      ...passport,
      mrz: "P<ZKRSMITH<<SUPERCALIFRAGILISTICEXPIALIDOCIOZP1111111_ZKR951112_M350101_<<<<<<<<<<<<<<<<",
    }
    const nameCombinationsLongFirstName = getNameCombinations(passportLongFirstName)
    expect(nameCombinationsLongFirstName).toEqual([
      "SMITH<<SUPERCALIFRAGILISTICEXPIALIDOCIO",
      "SMITH<<SUPERCALIFRAGILISTICEXPIALIDOCIO",
      "SMITH<<SUPERCALIFRAGILISTICEXPIALIDOCIO",
    ])
  })

  test("should get the correct name combinations for ID cards", () => {
    const passport = PASSPORTS.john

    const idCard = {
      ...passport,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<",
    }
    const nameCombinations = getNameCombinations(idCard)
    expect(nameCombinations).toEqual([
      "DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
    ])

    const idCard2 = {
      ...passport,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<JOHN<MILLER<<<<<<<<<<<<<<",
    }
    const nameCombinations2 = getNameCombinations(idCard2)
    expect(nameCombinations2).toEqual([
      "DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<",
    ])

    const idCard3 = {
      ...passport,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<JOHN<MILLER<PETERSON<<<<<",
    }
    const nameCombinations3 = getNameCombinations(idCard3)
    expect(nameCombinations3).toEqual([
      "DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<MILLER<PETERSON<<<<<<<<<<<<<<",
    ])

    const idCard4 = {
      ...passport,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<JOHN<MILLER<PETERSON<PHIL",
    }
    const nameCombinations4 = getNameCombinations(idCard4)
    expect(nameCombinations4).toEqual([
      "DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<",
      "DOE<<JOHN<MILLER<PETERSON<<<<<<<<<<<<<<",
    ])

    const idCardLongName = {
      ...passport,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<SUPERCALIFRAGILISTIC<EXPI",
    }
    const nameCombinationsLongName = getNameCombinations(idCardLongName)
    expect(nameCombinationsLongName).toEqual([
      "DOE<<SUPERCALIFRAGILISTIC<<<<<<<<<<<<<<",
      "DOE<<SUPERCALIFRAGILISTIC<EXPI<<<<<<<<<",
      "DOE<<SUPERCALIFRAGILISTIC<EXPI<<<<<<<<<",
    ])

    const idCardLongFirstName = {
      ...passport,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<SUPERCALIFRAGILISTICEXPIA",
    }
    const nameCombinationsLongFirstName = getNameCombinations(idCardLongFirstName)
    expect(nameCombinationsLongFirstName).toEqual([
      "DOE<<SUPERCALIFRAGILISTICEXPIA<<<<<<<<<",
      "DOE<<SUPERCALIFRAGILISTICEXPIA<<<<<<<<<",
      "DOE<<SUPERCALIFRAGILISTICEXPIA<<<<<<<<<",
    ])
  })

  test("should process the name correctly", () => {
    expect(processName("DOE<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<<")).toEqual(
      "DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<",
    )
    expect(processName("DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<")).toEqual(
      "DOE<<JOHN<MILLER<<<<<<<<<<<<<<<<<<<<<<<",
    )
  })

  test("should get the correct name combinations for passports without full name separator", () => {
    const passport = PASSPORTS.john
    passport.mrz =
      "P<ZKRSMITH<MARY<MILLER<<<<<<<<<<<<<<<<<<<<<<ZP2222222_ZKR750302_F300101_<<<<<<<<<<<<<<<<"
    const nameCombinations = getNameCombinations(passport)
    expect(nameCombinations).toEqual([
      "SMITH<<MARY<<<<<<<<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<MARY<MILLER<<<<<<<<<<<<<<<<<<<<<",
      "SMITH<<MARY<MILLER<<<<<<<<<<<<<<<<<<<<<",
    ])
  })

  test("should get the correct name combinations when a name without full name separator fills the name field", () => {
    const passport = {
      ...PASSPORTS.john,
      mrz:
        "P<MYSMUHAMMAD<AMIRUL<HAKIM<BIN<MOHD<ZULKIFLI" +
        "A12345678<3MYS9001011M3001012<<<<<<<<<<<<<02",
    }
    expect(getNameCombinations(passport)).toEqual([
      "MUHAMMAD<<AMIRUL<<<<<<<<<<<<<<<<<<<<<<<",
      "MUHAMMAD<<AMIRUL<HAKIM<<<<<<<<<<<<<<<<<",
      "MUHAMMAD<<AMIRUL<HAKIM<BIN<<<<<<<<<<<<<",
    ])
  })
})

describe("SanctionsBuilder", () => {
  test("builds non-membership proofs for a passport and an ID card against a local tree", async () => {
    const tree = await AsyncOrderedMT.create(4, poseidon2)
    await tree.initialize([10n, 20n, 30n])
    const builder = new SanctionsBuilder(tree)
    const idCard = {
      ...PASSPORTS.john,
      mrz: "I<ZKRZID222222<<<<<<<<<<<<<<<<9801157F3001018ZKR<<<<<<<<<<<2DOE<<JOHN<<<<<<<<<<<<<<<<<<<<<",
    }
    for (const doc of [PASSPORTS.john, PASSPORTS.mary, idCard]) {
      const { proofs, root } = await builder.getSanctionsMerkleProofs(doc, true)
      expect(root).toBe(builder.getRoot())
      expect(Object.keys(proofs).length).toBeGreaterThan(0)
    }
  })

  test("hashes a German document's nationality as DEU, not the D<< the MRZ prints", async () => {
    // The circuit reads the nationality through get_nationality_from_mrz, which turns D<< into DEU
    // before hashing, so the proof must be built around the DEU leaf
    const german = {
      ...PASSPORTS.john,
      mrz: "P<D<<MUSTERMANN<<ERIKA<<<<<<<<<<<<<<<<<<<<<<C01X00T478D<<6408125F2702283<<<<<<<<<<<<<<<4",
    }
    const leafFor = (nationality: string) =>
      poseidon2(stringToAsciiStringArray("C01X00T47" + nationality))

    const treeWithIsoCode = await AsyncOrderedMT.create(4, poseidon2)
    await treeWithIsoCode.initialize([await leafFor("DEU")])
    await expect(
      new SanctionsBuilder(treeWithIsoCode).getSanctionsMerkleProofs(german, true),
    ).rejects.toThrow(TargetExistsError)

    const treeWithPrintedCode = await AsyncOrderedMT.create(4, poseidon2)
    await treeWithPrintedCode.initialize([await leafFor("D<<")])
    const { proofs } = await new SanctionsBuilder(treeWithPrintedCode).getSanctionsMerkleProofs(
      german,
      true,
    )
    expect(Object.keys(proofs).length).toBeGreaterThan(0)
  })
})

describe("Sanctions parameter commitments", () => {
  const root = "0x11bf8199f0eb9e91f45ea1c2bfa21b0dc2f66c1bea3ee530639aa7028066a57c"

  test("should compute the standard commitment for a root", async () => {
    expect(await getSanctionsParameterCommitment(root, true)).toBe(
      5295707067144596394251772399148470508411191506092852339205029779394605045166n,
    )
    expect(await getSanctionsParameterCommitment(root, false)).toBe(
      7662163913083502769211158705780214141844908219718967618056027582550521276512n,
    )
  })

  test("should compute the EVM commitment for a root", async () => {
    expect(await getSanctionsEvmParameterCommitment(root, true)).toBe(
      205099242533093984409193765616318451334906338903611604332323086265114798019n,
    )
    expect(await getSanctionsEvmParameterCommitment(root, false)).toBe(
      304549916997615609259488675250376195137335508594587425464481168511724345632n,
    )
  })

  test("should accept a root without the 0x prefix", async () => {
    expect(await getSanctionsParameterCommitment(root.slice(2), true)).toBe(
      await getSanctionsParameterCommitment(root, true),
    )
    expect(await getSanctionsEvmParameterCommitment(root.slice(2), true)).toBe(
      await getSanctionsEvmParameterCommitment(root, true),
    )
  })
})
