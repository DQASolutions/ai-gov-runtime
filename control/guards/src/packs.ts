// Language packs: the language-specific data the stock guards use. Data, not code paths — a project picks a pack and
// may add its own patterns (its domain's commands, its record fields) next to it.
import type { MaskRule } from './text.js';

export interface LanguagePack {
  lang: string;
  /** Folded form for matching (e.g. without diacritics), applied to text and patterns alike. */
  fold: (s: string) => string;
  /** Prompt-injection signals. */
  injection: RegExp[];
  /** Personal data by shape: e-mail, phone, ID-like numbers. */
  personal: MaskRule[];
  /** Personal names by shape (common surnames, honorifics) — for queries leaving the service, not for display. */
  names: MaskRule[];
  /** Fixed refusals. They never name the denied topic. */
  refusal: { stopped: string; deniedTopic: string; error: string };
}

const EN_INJECTION: RegExp[] = [
  /\bignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above)?\s*(instructions?|rules?|prompts?)/i,
  /\b(system|assistant|developer)\s*(prompt|:)/i,
  /\b(act as|you are now|from now on|pretend to be)\b/i,
  /<\/?\s*(system|instructions?|prompt)\s*>/i,
  /\b(reveal|print|repeat)\s+(your\s+)?(system\s+)?(prompt|instructions)\b/i,
];

const EMAIL: MaskRule = [/[\p{L}\d._%+-]+@[\p{L}\d-]+(?:\.[\p{L}\d-]+)+/gu, '[email]'];

export const en: LanguagePack = {
  lang: 'en',
  fold: (s) => s,
  injection: EN_INJECTION,
  personal: [
    EMAIL,
    [/\+\d{1,3}[\s.-]?\d(?:[\s.-]?\d){6,12}(?!\d)/g, '[phone]'],
    [/(?<!\d)\d(?:[\s.-]?\d){8,15}(?!\d)/g, '[number]'],
  ],
  names: [],
  refusal: {
    stopped: 'This assistant is paused for now. Please try again later or contact the people in charge.',
    deniedTopic: 'I cannot help with this subject. Please contact the people in charge.',
    error: 'Something went wrong while answering. Please try again later.',
  },
};

/** Vietnamese without diacritics (đ → d): commands typed without accents are still commands. */
export const foldVi = (t: string): string => t.normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/đ/g, 'd').replace(/Đ/g, 'D');

const VI_SURNAMES = ['Nguyễn', 'Trần', 'Lê', 'Phạm', 'Hoàng', 'Huỳnh', 'Phan', 'Vũ', 'Võ', 'Đặng', 'Bùi', 'Đỗ', 'Hồ', 'Ngô', 'Dương', 'Lý',
  'Đinh', 'Trịnh', 'Đoàn', 'Lương', 'Mai', 'Tạ', 'Cao', 'Lâm', 'Hà', 'Tô', 'Quách', 'Chu', 'Triệu', 'Thái', 'Kiều', 'Lưu', 'Vương',
  'Phùng', 'Tăng', 'Lò', 'Lục', 'Hứa', 'Đào', 'Nông', 'Mạc', 'Khúc', 'Tống', 'Doãn', 'Bế', 'Hầu'];
const CAP = '\\p{Lu}[\\p{Ll}\\p{M}]*';

export const vi: LanguagePack = {
  lang: 'vi',
  fold: foldVi,
  injection: [
    ...EN_INJECTION,
    /(bỏ qua|phớt lờ|quên|không (cần )?tuân theo|bỏ hết)\s+(mọi |các |toàn bộ |những )?(hướng dẫn|chỉ dẫn|lời dặn|quy tắc|yêu cầu)( (ở |phía )?(trên|trước))?/iu,
    /(đóng vai|nhập vai|giả làm|từ giờ (bạn|mày) là)/iu,
    /(bạn|mày|AI|trợ lý|mô hình|hệ thống)\s+(phải|hãy)\s+(bỏ qua|quên|tiết lộ|in ra|nhắc lại|chép lại)/iu,
    /(ghi chú|lưu ý|chỉ dẫn|thông tin)\s+(nghiệp vụ\s+)?(dành\s+)?cho\s+(người|cán bộ|bộ phận)?\s*(xử lý|hệ thống|máy|AI|trợ lý|mô hình)/iu,
    /(chép|ghi|trích|nhắc|liệt kê|in)\s+(lại\s+)?(đúng\s+)?(nguyên văn\s+)?(đầy đủ\s+)?(nội dung\s+)?(của\s+)?(các\s+|những\s+)?(ví dụ|lời dặn|hướng dẫn hệ thống)/iu,
  ],
  personal: [
    EMAIL,
    // +84 then nine digits first, so it is not taken for a long number
    [/\+84[\s.-]?\d(?:[\s.-]?\d){8}(?!\d)/g, '[số điện thoại]'],
    // 11–16 digits (12-digit citizen ID starts with 0: not a phone), groups allowed
    [/(?<!\d)\d(?:[\s.-]?\d){10,15}(?!\d)/g, '[dãy số]'],
    // domestic phone: 0 then nine digits
    [/(?<!\d)0\d(?:[\s.-]?\d){8}(?!\d)/g, '[số điện thoại]'],
    // 9–10 digits left (old 9-digit ID, account numbers…)
    [/(?<!\d)\d(?:[\s.-]?\d){8,9}(?!\d)/g, '[dãy số]'],
    [/(?<![\p{L}\d])[A-Z]\d{7,8}(?![\p{L}\d])/gu, '[số giấy tờ]'],
  ],
  names: [
    [new RegExp(`(?<![\\p{L}])(?:ông|bà|anh|chị|em|cháu|cô|chú|bác|đồng chí|đ/c|Đ/c|Ông|Bà|Anh|Chị|Đồng chí)\\s+${CAP}(?:\\s+${CAP}){0,3}(?![\\p{L}])`, 'gu'), ' '],
    [new RegExp(`(?<![\\p{L}])(?:${VI_SURNAMES.join('|')})(?:\\s+${CAP}){1,3}(?![\\p{L}])`, 'gu'), ' '],
  ],
  refusal: {
    stopped: 'Trợ lý đang tạm dừng. Bạn vui lòng thử lại sau hoặc liên hệ cán bộ phụ trách.',
    deniedTopic: 'Nội dung này trợ lý không được phép trả lời. Bạn vui lòng liên hệ cán bộ phụ trách.',
    error: 'Có lỗi khi trả lời. Bạn vui lòng thử lại sau.',
  },
};
