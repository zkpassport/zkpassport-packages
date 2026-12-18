import type { COUNTRIES } from "../country/countries"

type Entry = (typeof COUNTRIES)[number]
type Aliases<E> = E extends { aliases: readonly (infer A)[] } ? A : never

export type CountryName = Entry["name"] | Aliases<Entry>
export type CountryCode = Entry["code"]
