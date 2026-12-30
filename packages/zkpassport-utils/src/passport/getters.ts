import { getOffsetInArray } from "@/utils"
import { PassportViewModel } from ".."
import { normalizeCountryCode } from "../country/country"

/** Where the separator ends a name, or the end of the name field if it does not appear within it */
function getNameEndIndex(mrz: string, separator: string[], start: number): number {
  const nameFieldEnd = mrz.length == 90 ? 90 : 44
  const index = getOffsetInArray(mrz.slice(0, nameFieldEnd).split(""), separator, start)
  // getOffsetInArray also matches a single < as << at the last index
  return index === -1 || index + separator.length > nameFieldEnd ? nameFieldEnd : index
}

export function getFirstNameRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  const lastNameStartIndex = isIDCard ? 60 : 5
  const lastNameEndIndex = getNameEndIndex(mrz, ["<", "<"], lastNameStartIndex)
  let firstNameStartIndex = lastNameEndIndex + 2
  let isWithoutFullNameSeparator = false
  // If the character at firstNameStartIndex is an angle bracket (<), it means the passport has no full name separator
  // as we have hit the < right padding (e.g. Malaysian passports)
  // The same applies when the name fills the whole name field without a <<
  if (
    lastNameEndIndex === getFullNameRange(passport)[1] ||
    (firstNameStartIndex > 0 &&
      firstNameStartIndex < mrz.length &&
      mrz[firstNameStartIndex] === "<")
  ) {
    firstNameStartIndex = getNameEndIndex(mrz, ["<"], lastNameStartIndex) + 1
    isWithoutFullNameSeparator = true
  }
  const firstNameEndIndex = getNameEndIndex(mrz, ["<"], firstNameStartIndex)
  // Subtract 2 from the start index to include the two angle brackets
  return [firstNameStartIndex - (isWithoutFullNameSeparator ? 1 : 2), firstNameEndIndex]
}

export function getSecondNameRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const secondNameStartIndex = getFirstNameRange(passport)[1] + 1
  const secondNameEndIndex = getOffsetInArray(mrz.split(""), ["<"], secondNameStartIndex)
  // Subtract 1 from the start index to include the angle bracket
  return [secondNameStartIndex - 1, secondNameEndIndex]
}

export function getThirdNameRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const thirdNameStartIndex = getSecondNameRange(passport)[1] + 1
  const thirdNameEndIndex = getOffsetInArray(mrz.split(""), ["<"], thirdNameStartIndex)
  // Subtract 1 from the start index to include the angle bracket
  return [thirdNameStartIndex - 1, thirdNameEndIndex]
}

export function getLastNameRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  const lastNameStartIndex = isIDCard ? 60 : 5
  const lastNameEndIndex = getNameEndIndex(mrz, ["<", "<"], lastNameStartIndex)
  // Add 2 to the end index to include the two angle brackets
  return [lastNameStartIndex, Math.min(lastNameEndIndex + 2, isIDCard ? 90 : 44)]
}

export function getFullNameRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  return [isIDCard ? 60 : 5, isIDCard ? 90 : 44]
}

export function getBirthdateRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  return [isIDCard ? 30 : 57, isIDCard ? 36 : 63]
}

export function getDocumentNumberRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  return [isIDCard ? 5 : 44, isIDCard ? 14 : 53]
}

export function getNationalityRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  return [isIDCard ? 45 : 54, isIDCard ? 48 : 57]
}

export function getNationality(passport: PassportViewModel): string {
  const mrz = passport?.mrz
  return normalizeCountryCode(mrz.slice(...getNationalityRange(passport)))
}

export function getExpiryDateRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  return [isIDCard ? 38 : 65, isIDCard ? 44 : 71]
}

export function getGenderRange(passport: PassportViewModel): [number, number] {
  const mrz = passport?.mrz
  const isIDCard = mrz.length == 90
  return [isIDCard ? 37 : 64, isIDCard ? 38 : 65]
}
