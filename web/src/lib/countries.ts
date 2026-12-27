import { countryName } from './meta'

/** 常用地区，选择器默认只展示这些 */
export const COMMON_COUNTRIES =
  'CN HK MO TW US JP KR SG GB DE FR RU AU CA IN BR NL UA VN TH MY ID PH IT ES PL SE CH TR IR KP KZ PK BD AE SA IL ZA EG NG AR MX NZ IE'.split(' ')

const ISO =
  'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GT GU GW GY HK HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(' ')

const english = new Intl.DisplayNames(['en'], { type: 'region' })

export interface Country {
  code: string
  name: string
  /** 小写的代码、中文名与英文名，供搜索匹配 */
  search: string
}

const entry = (code: string, extra: string): Country => ({ code, name: countryName(code), search: `${code} ${countryName(code)} ${extra}`.toLowerCase() })

/** 常用在前，其余按代码排序；末尾为没有国家代码的特殊来源 */
export const COUNTRIES: Country[] = [
  ...[...COMMON_COUNTRIES, ...ISO.filter((c) => !COMMON_COUNTRIES.includes(c))].map((c) => entry(c, english.of(c) ?? '')),
  entry('LOCAL', 'lan private 局域网 本地'),
  entry('ZZ', 'unknown'),
]

// Windows 没有国旗字形，会把旗帜显示成两个字母，此时只保留代码标签
const HAS_FLAGS = !/Windows/.test(navigator.userAgent)

/** 国旗 emoji；没有旗帜时为空 */
export const flag = (code: string) =>
  HAS_FLAGS && /^[A-Z]{2}$/.test(code) && code !== 'ZZ' ? String.fromCodePoint(...[...code].map((c) => 0x1f1a5 + c.charCodeAt(0))) : ''
