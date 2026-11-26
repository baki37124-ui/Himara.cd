import 'dotenv/config';
import express from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import v8 from 'v8';
import JSZip from 'jszip';
import { GoogleGenAI } from '@google/genai';
import { createServer as createViteServer } from 'vite';

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MOTHER_ADMIN_EMAIL = 'baki37124@gmail.com';
const adminSessions = new Set<string>();
const clientSessions = new Set<string>();
const vendorSessions = new Set<string>();

function formatKinshasaDateTime(date = new Date()): {
  dateFormatted: string;
  timeFormatted: string;
  iso: string;
} {
  try {
    const dateFormatted = new Intl.DateTimeFormat('fr-FR', {
      timeZone: 'Africa/Kinshasa',
      day: '2-digit',
      month: '2-digit',
      year: 'numeric',
    }).format(date);
    const timeFormatted = new Intl.DateTimeFormat('fr-FR', {
      timeZone: 'Africa/Kinshasa',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(date);
    return { dateFormatted, timeFormatted, iso: date.toISOString() };
  } catch {
    return {
      dateFormatted: date.toLocaleDateString('fr-FR'),
      timeFormatted: date.toLocaleTimeString('fr-FR', { hour12: false }),
      iso: date.toISOString(),
    };
  }
}

function hashSecretScrypt(secret: string, saltHex?: string): { hashHex: string; saltHex: string } {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 64).toString('hex');
  return { hashHex: derived, saltHex: salt };
}

function verifySecretScrypt(secret: string, expectedHashHex: string, saltHex: string): boolean {
  try {
    const derived = crypto.scryptSync(secret, saltHex, 64);
    const expected = Buffer.from(expectedHashHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function normalizePhone(phone: string): string {
  const cleaned = String(phone || '').trim().replace(/[\s\-().]/g, '');
  if (cleaned.startsWith('00')) {
    return `+${cleaned.slice(2)}`;
  }
  return cleaned;
}

function getSessionSecret(store: { sessionSecret?: string }): string {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16) {
    return process.env.SESSION_SECRET.trim();
  }
  if (!store.sessionSecret) {
    store.sessionSecret = crypto.randomBytes(32).toString('hex');
  }
  return store.sessionSecret;
}

function createSignedToken(role: 'client' | 'vendor', subjectId: string, secret: string): string {
  const payload = Buffer.from(
    JSON.stringify({
      role,
      sub: subjectId,
      iat: Date.now(),
      exp: Date.now() + 30 * 24 * 60 * 60 * 1000,
    }),
    'utf8'
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySignedToken(token: string, expectedRole: 'client' | 'vendor', secret: string): string | null {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 2) return null;
    const [payload, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
    if (!safeEqualStrings(sig, expectedSig)) return null;
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      role?: string;
      sub?: string;
      exp?: number;
    };
    if (decoded.role !== expectedRole || !decoded.sub) return null;
    if (typeof decoded.exp === 'number' && decoded.exp < Date.now()) return null;
    return decoded.sub;
  } catch {
    return null;
  }
}

function getBearerToken(req: express.Request): string {
  const auth = String(req.headers.authorization || '');
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return '';
}

function escapeXml(value: string): string {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

app.use(express.json({ limit: '50mb' }));

interface EmailNotification {
  id: string;
  type: 'Accusé de réception' | 'Notification de vente' | 'Notification de sécurité';
  recipient: string;
  subject: string;
  summary: string;
  deliveryMode: 'Enregistré (SMTP non configuré)' | 'Envoyé';
  createdAt: string;
}

interface SocialPlatformStatus {
  platform: 'TikTok' | 'Facebook' | 'Instagram' | 'LinkedIn' | 'X' | 'Telegram' | 'Webhook';
  status: 'Publié via API' | 'Transmis au webhook' | 'En attente de connexion API/Webhook' | 'Erreur API';
  detail?: string;
}

interface SocialCredentials {
  facebookPageId?: string;
  facebookPageAccessToken?: string;
  instagramAccountId?: string;
  instagramAccessToken?: string;
  linkedinAuthorUrn?: string;
  linkedinAccessToken?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  tiktokWebhookUrl?: string;
  tiktokAccessToken?: string;
}

interface SocialBroadcast {
  id: string;
  title: string;
  url: string;
  caption?: string;
  imageUrl?: string;
  platforms: Array<'TikTok' | 'Facebook' | 'Instagram' | 'LinkedIn'>;
  status: 'Publié sur API connectées' | 'Transmis au webhook' | 'En attente de jeton API (OAuth/Webhook)';
  platformResults?: SocialPlatformStatus[];
  createdAt: string;
}

interface UpcomingWork {
  id: string;
  title: string;
  creatorName: string;
  category: string;
  expectedRelease: string;
  synopsis: string;
  notifyCount: number;
  createdAt: string;
}

interface StoredMediaFile {
  id: string;
  fileName: string;
  storedName?: string;
  mimeType: string;
  sizeBytes: number;
  category: 'audio' | 'video' | 'document' | 'image' | 'autre';
  storageMode: 'Coffre local HIMARA (sans plafond applicatif)' | 'Stockage Cloud S3/R2';
  url: string;
  uploadedBy: string;
  createdAt: string;
}

interface WithdrawalRecord {
  id: string;
  createdAt: string;
  vendorName: string;
  ownerEmail: string;
  payoutMethod: string;
  accountDestination: string;
  amountCdf: number;
  status: 'En attente' | 'Approuvé & Transféré' | 'Rejeté';
  referenceCode: string;
}

interface FoundationEntry {
  id: string;
  name: string;
  category: string;
  countryOrCity: string;
  url: string;
  description: string;
  addedBy: string;
  createdAt: string;
}

interface RuntimeStore {
  motherEmail: string;
  sessionSecret?: string;
  adminPasswordHash?: string;
  adminPasswordSalt?: string;
  commissionRatePercent: number;
  socialWebhookUrl: string;
  socialCredentials?: SocialCredentials;
  openingAdTitle: string;
  openingAdVideoUrl: string;
  cloudStorageProvider: string;
  cloudStorageBucketUrl: string;
  storedFiles: StoredMediaFile[];
  orders: Array<{
    id: string;
    receiptNumber?: string;
    createdAt: string;
    orderDateFormatted?: string;
    orderTimeFormatted?: string;
    customerName: string;
    customerPhone: string;
    customerEmail: string;
    shippingZone: 'Kinshasa' | 'Provinces RDC' | 'International';
    shippingAddress: string;
    shippingFeeCdf: number;
    paymentMethodId: string;
    paymentMethodLabel: string;
    paymentStatus: string;
    orderStatus: string;
    trackingNumber: string;
    vendorPhone?: string;
    vendorRccmNif?: string;
    vendorAddress?: string;
    currency?: string;
    items: Array<{
      productId: string;
      title: string;
      quantity: number;
      unitPriceCdf: number;
      format: string;
      commissionRatePercent?: number;
      vendorName?: string;
    }>;
    subtotalCdf?: number;
    commissionCdf: number;
    netVendorRevenueCdf: number;
    contractsAccepted: boolean;
    clientRegulationsAccepted?: boolean;
    contractsAcceptedAt?: string;
    rightsCertificateCode: string;
    totalCdf: number;
  }>;
  withdrawals: WithdrawalRecord[];
  foundations: FoundationEntry[];
  clientAccounts: Array<{
    id: string;
    createdAt: string;
    fullName: string;
    email: string;
    phone: string;
    city: string;
    country: string;
    address: string;
    passwordHash: string;
    passwordSalt: string;
    clientRegulationsAccepted: boolean;
    acceptedDate?: string;
    acceptedTime?: string;
  }>;
  vendorApplications: Array<{
    id: string;
    createdAt: string;
    shopName: string;
    ownerName: string;
    category: string;
    city: string;
    country: string;
    address?: string;
    phone: string;
    email: string;
    rccmIdNatNif?: string;
    shopIdentifier?: string;
    description: string;
    deliveryCountries?: string;
    acceptedPayments?: string;
    mainCurrency?: 'CDF' | 'USD' | 'Autre';
    salesZone?: 'RDC' | 'International' | 'RDC + International';
    formulaRate?: 12 | 18;
    representativeName?: string;
    contractsAccepted?: boolean;
    acceptedDate?: string;
    acceptedTime?: string;
    acceptedAtIso?: string;
    passwordHash?: string;
    passwordSalt?: string;
    status: 'En attente' | 'Actif' | 'Suspendu';
  }>;
  authorSubmissions: Array<{
    id: string;
    createdAt: string;
    authorName: string;
    bookTitle: string;
    genre: string;
    serviceType: string;
    format: string;
    email: string;
    phone: string;
    summary: string;
    contractsAccepted?: boolean;
    acceptedDate?: string;
    acceptedTime?: string;
    status: string;
  }>;
  supportTickets: Array<{
    id: string;
    createdAt: string;
    name: string;
    email: string;
    topic: string;
    message: string;
    status: string;
  }>;
  newsletterEmails: string[];
  customProducts: Array<{
    id: string;
    sku: string;
    title: string;
    description: string;
    categoryGroup: string;
    subCategory: string;
    format: string;
    origin: string;
    priceCdf: number;
    stock: number;
    warehouseLocation: string;
    vendorId: string;
    vendorName: string;
    authorName?: string;
    isbn?: string;
    excerpt?: string;
    audioExcerptUrl?: string;
    videoExcerptUrl?: string;
    imageUrl: string;
    isOfficialPublication?: boolean;
    rating: number;
    reviewCount: number;
    specs: Record<string, string>;
    reviews: Array<{
      id: string;
      author: string;
      rating: number;
      comment: string;
      date: string;
      verifiedPurchase: boolean;
    }>;
    likesCount?: number;
    isCustom?: boolean;
  }>;
  deletedProductIds: string[];
  productLikes: Record<string, number>;
  productReviews: Record<
    string,
    Array<{
      id: string;
      author: string;
      rating: number;
      comment: string;
      date: string;
      verifiedPurchase: boolean;
    }>
  >;
  upcomingWorks: UpcomingWork[];
  emailNotifications: EmailNotification[];
  socialBroadcasts: SocialBroadcast[];
}

const DATA_DIR = path.resolve(process.cwd(), '.data');
const VAULT_DIR = path.join(DATA_DIR, 'vault');
const STORE_FILE = path.join(DATA_DIR, 'himara-runtime.json');

const defaultStore: RuntimeStore = {
  motherEmail: MOTHER_ADMIN_EMAIL,
  commissionRatePercent: 12,
  socialWebhookUrl: '',
  openingAdTitle: "Bienvenue chez Himara, l'Okapi du monde — Vidéo d'annonce officielle",
  openingAdVideoUrl: '/legacy-assets/himara-ouverture.mp4',
  cloudStorageProvider: 'Coffre local évolutif + Passerelle S3 / Cloudflare R2 (illimité)',
  cloudStorageBucketUrl: '',
  storedFiles: [
    {
      id: 'media-opening-video',
      fileName: 'himara-ouverture.mp4',
      mimeType: 'video/mp4',
      sizeBytes: 888435,
      category: 'video',
      storageMode: 'Coffre local HIMARA (sans plafond applicatif)',
      url: '/legacy-assets/himara-ouverture.mp4',
      uploadedBy: MOTHER_ADMIN_EMAIL,
      createdAt: '2026-11-25T09:00:00.000Z',
    },
    {
      id: 'media-ndoto-audio',
      fileName: 'himara-extrait-ndoto.mp3',
      mimeType: 'audio/mpeg',
      sizeBytes: 673280,
      category: 'audio',
      storageMode: 'Coffre local HIMARA (sans plafond applicatif)',
      url: '/legacy-assets/himara-extrait-ndoto.mp3',
      uploadedBy: 'Fabrice Mwepu',
      createdAt: '2026-11-25T09:05:00.000Z',
    },
    {
      id: 'media-voix-congo',
      fileName: 'himara-voix-congo.mp3',
      mimeType: 'audio/mpeg',
      sizeBytes: 577536,
      category: 'audio',
      storageMode: 'Coffre local HIMARA (sans plafond applicatif)',
      url: '/legacy-assets/himara-voix-congo.mp3',
      uploadedBy: 'Collectif HIMARA Audio',
      createdAt: '2026-11-25T09:10:00.000Z',
    },
  ],
  orders: [
    {
      id: 'HIM-2026-1041',
      receiptNumber: 'REC-2026-1041',
      createdAt: '2026-11-24T14:20:00.000Z',
      orderDateFormatted: '24/11/2026',
      orderTimeFormatted: '15:20:00',
      customerName: 'Patrick Ilunga',
      customerPhone: '+243810000000',
      customerEmail: 'patrick.ilunga@example.cd',
      shippingZone: 'Kinshasa',
      shippingAddress: 'Gombe, Avenue du Port, Kinshasa',
      shippingFeeCdf: 5000,
      paymentMethodId: 'cod_kinshasa',
      paymentMethodLabel: 'Paiement à la livraison (Kinshasa)',
      paymentStatus: 'Paiement à la livraison',
      orderStatus: 'En préparation',
      trackingNumber: 'KIN-HIM-88412',
      vendorPhone: '+243980101075',
      vendorRccmNif: 'CD/KIN/HIMARA-2026',
      vendorAddress: 'Kinshasa, RDC — www.himara.com / himara.cd',
      currency: 'CDF',
      items: [
        {
          productId: 'ndoto-reve-8',
          title: 'NDOTO « RÊVE »',
          quantity: 1,
          unitPriceCdf: 31000,
          format: 'physique',
          commissionRatePercent: 12,
          vendorName: 'HIMARA Édition & Librairie Officielle',
        },
      ],
      subtotalCdf: 31000,
      commissionCdf: 3720,
      netVendorRevenueCdf: 27280,
      contractsAccepted: true,
      clientRegulationsAccepted: true,
      contractsAcceptedAt: '2026-11-24T14:20:00.000Z',
      rightsCertificateCode: 'HIM-DROITS-2026-1041',
      totalCdf: 36000,
    },
  ],
  withdrawals: [
    {
      id: 'RET-2026-001',
      createdAt: '2026-11-24T16:10:00.000Z',
      vendorName: 'HIMARA Édition & Librairie Officielle',
      ownerEmail: MOTHER_ADMIN_EMAIL,
      payoutMethod: 'M-Pesa (Vodacom RDC)',
      accountDestination: '+243980101075',
      amountCdf: 27280,
      status: 'Approuvé & Transféré',
      referenceCode: 'HIM-PAY-84102',
    },
  ],
  foundations: [
    {
      id: 'fond-himara-education',
      name: 'Fondation HIMARA pour la Lecture, les Sciences & les Arts (RDC)',
      category: 'Éducation, Littérature & Jeunesse',
      countryOrCity: 'Kinshasa & Provinces RDC',
      url: 'https://himara.cd/fondation-lecture',
      description:
        'Soutien aux bibliothèques scolaires, publication gratuite des mémoires et TFC prometteurs, et bourses d’ateliers pour jeunes peintres, dessinateurs et cordonniers.',
      addedBy: MOTHER_ADMIN_EMAIL,
      createdAt: '2026-11-25T09:00:00.000Z',
    },
    {
      id: 'fond-okapi-conservation',
      name: 'Initiative Okapi & Forêts du Bassin du Congo',
      category: 'Environnement, Faune & Forêts',
      countryOrCity: 'Ituri / Nord-Kivu, RDC',
      url: 'https://www.okapiconservation.org',
      description:
        'Sensibilisation à la protection de l’okapi, des forêts tropicales et des cours d’eau du Bassin du Congo en lien avec l’identité « Himara, l’Okapi du monde ».',
      addedBy: MOTHER_ADMIN_EMAIL,
      createdAt: '2026-11-25T09:30:00.000Z',
    },
  ],
  clientAccounts: [],
  vendorApplications: [
    {
      id: 'VND-001',
      createdAt: '2026-11-23T09:00:00.000Z',
      shopName: 'Librairie Lubumbashi Savoirs',
      ownerName: 'Jean-Marc Kasongo',
      category: "Maisons d'édition",
      city: 'Lubumbashi',
      country: 'République Démocratique du Congo',
      address: 'Avenue Mobutu, Lubumbashi, Haut-Katanga',
      phone: '+243970000001',
      email: 'contact@lubumbashi-savoirs.cd',
      rccmIdNatNif: 'CD/LSH/RCCM/26-B-0412',
      shopIdentifier: 'lubumbashi-savoirs',
      description: 'Distribution d’ouvrages universitaires et manuels scolaires dans le Haut-Katanga.',
      deliveryCountries: 'RDC & Afrique Centrale',
      acceptedPayments: 'M-Pesa, Airtel Money, Virement bancaire RDC',
      mainCurrency: 'CDF',
      salesZone: 'RDC + International',
      formulaRate: 12,
      representativeName: 'Jean-Marc Kasongo',
      contractsAccepted: true,
      acceptedDate: '23/11/2026',
      acceptedTime: '10:00:00',
      acceptedAtIso: '2026-11-23T09:00:00.000Z',
      status: 'En attente',
    },
  ],
  authorSubmissions: [],
  supportTickets: [],
  newsletterEmails: [],
  customProducts: [],
  deletedProductIds: [],
  productLikes: {
    'ndoto-reve-8': 24,
    'kivu-cafe-arabica': 15,
  },
  productReviews: {},
  upcomingWorks: [
    {
      id: 'up-1',
      title: 'Collection Travaux Scientifiques Universitaires (TFC, Mémoires, DEA, Thèses)',
      creatorName: 'Pôle Scientifique & Universités RDC',
      category: 'Scientifiques (TFC / Mémoire / DEA / Thèse / Article)',
      expectedRelease: 'Décembre 2026',
      synopsis: 'Ouverture du dépôt structuré des travaux de fin de cycle, mémoires de licence, DEA, thèses doctorales et articles scientifiques évalués.',
      notifyCount: 14,
      createdAt: '2026-11-25T10:00:00.000Z',
    },
    {
      id: 'up-2',
      title: 'NDOTO « RÊVE » — Édition Livre Audio Intégral',
      creatorName: 'Fabrice Mwepu',
      category: 'Livres audio',
      expectedRelease: '1er Trimestre 2027',
      synopsis: 'Adaptation audio officielle du roman NDOTO « RÊVE » avec lecture dramatisée en français et ambiance sonore de Kinshasa.',
      notifyCount: 29,
      createdAt: '2026-11-25T11:30:00.000Z',
    },
  ],
  emailNotifications: [
    {
      id: 'MAIL-INIT-1',
      type: 'Notification de sécurité',
      recipient: MOTHER_ADMIN_EMAIL,
      subject: 'Initialisation du compte administrateur mère HIMARA',
      summary: `Compte administrateur principal rattaché à ${MOTHER_ADMIN_EMAIL}.`,
      deliveryMode: 'Enregistré (SMTP non configuré)',
      createdAt: '2026-11-25T08:00:00.000Z',
    },
  ],
  socialBroadcasts: [],
};

function loadStore(): RuntimeStore {
  try {
    if (fs.existsSync(STORE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
      const mergedOrders = Array.isArray(parsed.orders)
        ? parsed.orders.map((o: RuntimeStore['orders'][number]) => {
            const sub =
              typeof o.subtotalCdf === 'number'
                ? o.subtotalCdf
                : Math.max(0, Number(o.totalCdf || 0) - Number(o.shippingFeeCdf || 0));
            const comm =
              typeof o.commissionCdf === 'number' ? o.commissionCdf : Math.round((sub * 12) / 100);
            return {
              ...o,
              receiptNumber: o.receiptNumber || `REC-${o.id}`,
              orderDateFormatted: o.orderDateFormatted || new Date(o.createdAt).toLocaleDateString('fr-FR'),
              orderTimeFormatted:
                o.orderTimeFormatted ||
                new Date(o.createdAt).toLocaleTimeString('fr-FR', { hour12: false }),
              vendorPhone: o.vendorPhone || '+243980101075',
              vendorRccmNif: o.vendorRccmNif || 'CD/KIN/HIMARA-2026',
              vendorAddress: o.vendorAddress || 'Kinshasa, RDC — www.himara.com / himara.cd',
              currency: o.currency || 'CDF',
              subtotalCdf: sub,
              commissionCdf: comm,
              netVendorRevenueCdf:
                typeof o.netVendorRevenueCdf === 'number' ? o.netVendorRevenueCdf : Math.max(0, sub - comm),
              contractsAccepted: typeof o.contractsAccepted === 'boolean' ? o.contractsAccepted : true,
              clientRegulationsAccepted:
                typeof o.clientRegulationsAccepted === 'boolean' ? o.clientRegulationsAccepted : true,
              rightsCertificateCode: o.rightsCertificateCode || `HIM-DROITS-${o.id}`,
            };
          })
        : structuredClone(defaultStore.orders);

      return {
        ...defaultStore,
        ...parsed,
        clientAccounts: Array.isArray(parsed.clientAccounts) ? parsed.clientAccounts : [],
        orders: mergedOrders,
        withdrawals:
          Array.isArray(parsed.withdrawals) && parsed.withdrawals.length > 0
            ? parsed.withdrawals
            : structuredClone(defaultStore.withdrawals),
        foundations:
          Array.isArray(parsed.foundations) && parsed.foundations.length > 0
            ? parsed.foundations
            : structuredClone(defaultStore.foundations),
      };
    }
  } catch {
    // Fallback to default store if storage read fails
  }
  return structuredClone(defaultStore);
}

function saveStore(store: RuntimeStore) {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmpFile = `${STORE_FILE}.tmp-${process.pid}`;
    fs.writeFileSync(tmpFile, JSON.stringify(store, null, 2));
    fs.renameSync(tmpFile, STORE_FILE);
  } catch {
    // Keep operating in-memory if filesystem write is unavailable
  }
}

const runtimeStore = loadStore();

function recordEmailNotification(
  type: EmailNotification['type'],
  recipient: string,
  subject: string,
  summary: string
): EmailNotification {
  const entry: EmailNotification = {
    id: `MAIL-${Math.floor(10000 + Math.random() * 89999)}`,
    type,
    recipient: recipient || MOTHER_ADMIN_EMAIL,
    subject,
    summary,
    deliveryMode: 'Enregistré (SMTP non configuré)',
    createdAt: new Date().toISOString(),
  };
  runtimeStore.emailNotifications.unshift(entry);
  if (runtimeStore.emailNotifications.length > 60) {
    runtimeStore.emailNotifications = runtimeStore.emailNotifications.slice(0, 60);
  }
  return entry;
}

async function fetchWithTimeout(input: string, init: RequestInit, timeoutMs = 8000): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

interface BroadcastInput {
  title: string;
  url: string;
  description?: string;
  category?: string;
  priceLabel?: string;
  imageUrl?: string;
  platforms?: SocialBroadcast['platforms'];
  baseOrigin?: string;
}

async function dispatchSocialBroadcast(
  titleOrInput: string | BroadcastInput,
  legacyUrl?: string,
  legacyPlatforms?: SocialBroadcast['platforms']
) {
  const input: BroadcastInput =
    typeof titleOrInput === 'string'
      ? { title: titleOrInput, url: legacyUrl || '/', platforms: legacyPlatforms }
      : titleOrInput;

  const targets: SocialBroadcast['platforms'] =
    input.platforms && input.platforms.length > 0
      ? input.platforms
      : ['TikTok', 'Facebook', 'Instagram', 'LinkedIn'];

  const siteOrigin = (input.baseOrigin || process.env.PUBLIC_SITE_URL || 'https://himara.cd').replace(/\/+$/, '');
  const canonicalUrl = input.url.startsWith('http')
    ? input.url
    : `${siteOrigin}${input.url.startsWith('/') ? '' : '/'}${input.url}`;
  const absoluteImageUrl = input.imageUrl
    ? input.imageUrl.startsWith('http')
      ? input.imageUrl
      : `${siteOrigin}${input.imageUrl.startsWith('/') ? '' : '/'}${input.imageUrl}`
    : `${siteOrigin}/legacy-assets/himara_creators_studio.jpg`;

  const captionLines = [
    `Nouveau sur HIMARA : ${input.title}`,
    input.category ? `Rayon : ${input.category}` : '',
    input.priceLabel ? `Tarif : ${input.priceLabel}` : '',
    input.description ? input.description.slice(0, 220) : '',
    `Découvrir sur HIMARA : ${canonicalUrl}`,
    '#HIMARA #RDC #Kinshasa #CultureCongolaise #LibrairieHIMARA',
  ].filter(Boolean);
  const caption = captionLines.join('\n');

  const creds = runtimeStore.socialCredentials || {};
  const webhook = (runtimeStore.socialWebhookUrl || process.env.SOCIAL_WEBHOOK_URL || '').trim();
  const fbPageId = (creds.facebookPageId || process.env.FACEBOOK_PAGE_ID || '').trim();
  const fbToken = (creds.facebookPageAccessToken || process.env.FACEBOOK_PAGE_TOKEN || '').trim();
  const igAccountId = (creds.instagramAccountId || process.env.INSTAGRAM_ACCOUNT_ID || '').trim();
  const igToken = (creds.instagramAccessToken || process.env.INSTAGRAM_ACCESS_TOKEN || '').trim();
  const liUrn = (creds.linkedinAuthorUrn || process.env.LINKEDIN_AUTHOR_URN || '').trim();
  const liToken = (creds.linkedinAccessToken || process.env.LINKEDIN_ACCESS_TOKEN || '').trim();
  const tgToken = (creds.telegramBotToken || process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const tgChatId = (creds.telegramChatId || process.env.TELEGRAM_CHAT_ID || '').trim();
  const tiktokHook = (creds.tiktokWebhookUrl || process.env.TIKTOK_WEBHOOK_URL || '').trim();

  const platformResults: SocialPlatformStatus[] = [];
  let anyDirectApiOk = false;
  let webhookOk = false;

  const tasks: Array<Promise<void>> = [];

  if (webhook.startsWith('http')) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(webhook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              site: 'HIMARA',
              sourceDomain: 'himara.cd',
              title: input.title,
              url: canonicalUrl,
              relativeUrl: input.url,
              caption,
              description: input.description || '',
              category: input.category || '',
              priceLabel: input.priceLabel || '',
              imageUrl: absoluteImageUrl,
              platforms: targets,
              rssFeedUrl: `${siteOrigin}/api/feed/rss.xml`,
              jsonFeedUrl: `${siteOrigin}/api/feed/publications.json`,
              timestamp: new Date().toISOString(),
            }),
          });
          if (resp.ok) {
            webhookOk = true;
            platformResults.push({
              platform: 'Webhook',
              status: 'Transmis au webhook',
              detail: `HTTP ${resp.status} — relais Make/Zapier/n8n activé`,
            });
          } else {
            platformResults.push({
              platform: 'Webhook',
              status: 'Erreur API',
              detail: `Webhook HTTP ${resp.status}`,
            });
          }
        } catch (err) {
          platformResults.push({
            platform: 'Webhook',
            status: 'Erreur API',
            detail: err instanceof Error ? err.message : 'Erreur réseau webhook',
          });
        }
      })()
    );
  } else {
    platformResults.push({
      platform: 'Webhook',
      status: 'En attente de connexion API/Webhook',
      detail: 'Ajoutez une URL Make/Zapier/n8n ou abonnez-vous au flux RSS /api/feed/rss.xml',
    });
  }

  if (fbPageId && fbToken) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(
            `https://graph.facebook.com/v21.0/${encodeURIComponent(fbPageId)}/feed`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                message: caption,
                link: canonicalUrl,
                access_token: fbToken,
              }),
            }
          );
          if (resp.ok) {
            anyDirectApiOk = true;
            platformResults.push({
              platform: 'Facebook',
              status: 'Publié via API',
              detail: `Page ${fbPageId}`,
            });
          } else {
            platformResults.push({
              platform: 'Facebook',
              status: 'Erreur API',
              detail: `Graph API HTTP ${resp.status}`,
            });
          }
        } catch (err) {
          platformResults.push({
            platform: 'Facebook',
            status: 'Erreur API',
            detail: err instanceof Error ? err.message : 'Erreur Graph API Facebook',
          });
        }
      })()
    );
  }

  if (igAccountId && igToken) {
    tasks.push(
      (async () => {
        try {
          const createResp = await fetchWithTimeout(
            `https://graph.facebook.com/v21.0/${encodeURIComponent(igAccountId)}/media`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                image_url: absoluteImageUrl,
                caption,
                access_token: igToken,
              }),
            }
          );
          const createData = (await createResp.json().catch(() => ({}))) as { id?: string };
          if (createResp.ok && createData.id) {
            const pubResp = await fetchWithTimeout(
              `https://graph.facebook.com/v21.0/${encodeURIComponent(igAccountId)}/media_publish`,
              {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  creation_id: createData.id,
                  access_token: igToken,
                }),
              }
            );
            if (pubResp.ok) {
              anyDirectApiOk = true;
              platformResults.push({
                platform: 'Instagram',
                status: 'Publié via API',
                detail: `Compte IG ${igAccountId}`,
              });
              return;
            }
          }
          platformResults.push({
            platform: 'Instagram',
            status: 'Erreur API',
            detail: `Instagram Graph HTTP ${createResp.status}`,
          });
        } catch (err) {
          platformResults.push({
            platform: 'Instagram',
            status: 'Erreur API',
            detail: err instanceof Error ? err.message : 'Erreur API Instagram',
          });
        }
      })()
    );
  }

  if (liUrn && liToken) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout('https://api.linkedin.com/v2/ugcPosts', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${liToken}`,
              'X-Restli-Protocol-Version': '2.0.0',
            },
            body: JSON.stringify({
              author: liUrn,
              lifecycleState: 'PUBLISHED',
              specificContent: {
                'com.linkedin.ugc.ShareContent': {
                  shareCommentary: { text: caption },
                  shareMediaCategory: 'ARTICLE',
                  media: [
                    {
                      status: 'READY',
                      originalUrl: canonicalUrl,
                      title: { text: input.title },
                    },
                  ],
                },
              },
              visibility: { 'com.linkedin.ugc.MemberNetworkVisibility': 'PUBLIC' },
            }),
          });
          if (resp.ok) {
            anyDirectApiOk = true;
            platformResults.push({
              platform: 'LinkedIn',
              status: 'Publié via API',
              detail: 'LinkedIn Share API',
            });
          } else {
            platformResults.push({
              platform: 'LinkedIn',
              status: 'Erreur API',
              detail: `LinkedIn HTTP ${resp.status}`,
            });
          }
        } catch (err) {
          platformResults.push({
            platform: 'LinkedIn',
            status: 'Erreur API',
            detail: err instanceof Error ? err.message : 'Erreur API LinkedIn',
          });
        }
      })()
    );
  }

  if (tgToken && tgChatId) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(
            `https://api.telegram.org/bot${encodeURIComponent(tgToken)}/sendMessage`,
            {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                chat_id: tgChatId,
                text: caption,
              }),
            }
          );
          if (resp.ok) {
            anyDirectApiOk = true;
            platformResults.push({
              platform: 'Telegram',
              status: 'Publié via API',
              detail: `Canal ${tgChatId}`,
            });
          } else {
            platformResults.push({
              platform: 'Telegram',
              status: 'Erreur API',
              detail: `Telegram HTTP ${resp.status}`,
            });
          }
        } catch (err) {
          platformResults.push({
            platform: 'Telegram',
            status: 'Erreur API',
            detail: err instanceof Error ? err.message : 'Erreur Bot Telegram',
          });
        }
      })()
    );
  }

  if (tiktokHook.startsWith('http')) {
    tasks.push(
      (async () => {
        try {
          const resp = await fetchWithTimeout(tiktokHook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              platform: 'TikTok',
              title: input.title,
              caption,
              url: canonicalUrl,
              imageUrl: absoluteImageUrl,
            }),
          });
          if (resp.ok) {
            webhookOk = true;
            platformResults.push({
              platform: 'TikTok',
              status: 'Transmis au webhook',
              detail: 'Passerelle TikTok activée',
            });
          } else {
            platformResults.push({
              platform: 'TikTok',
              status: 'Erreur API',
              detail: `TikTok Webhook HTTP ${resp.status}`,
            });
          }
        } catch (err) {
          platformResults.push({
            platform: 'TikTok',
            status: 'Erreur API',
            detail: err instanceof Error ? err.message : 'Erreur passerelle TikTok',
          });
        }
      })()
    );
  }

  await Promise.allSettled(tasks);

  for (const p of targets) {
    const already = platformResults.some((r) => r.platform === p);
    if (!already) {
      platformResults.push({
        platform: p,
        status: webhookOk ? 'Transmis au webhook' : 'En attente de connexion API/Webhook',
        detail: webhookOk ? 'Relayé via Webhook universel' : 'Partage direct 1-clic & flux RSS prêts',
      });
    }
  }

  const status: SocialBroadcast['status'] = anyDirectApiOk
    ? 'Publié sur API connectées'
    : webhookOk
    ? 'Transmis au webhook'
    : 'En attente de jeton API (OAuth/Webhook)';

  const record: SocialBroadcast = {
    id: `SOC-${Math.floor(1000 + Math.random() * 9000)}`,
    title: input.title,
    url: input.url,
    caption,
    imageUrl: input.imageUrl,
    platforms: targets,
    status,
    platformResults,
    createdAt: new Date().toISOString(),
  };
  runtimeStore.socialBroadcasts.unshift(record);
  if (runtimeStore.socialBroadcasts.length > 80) {
    runtimeStore.socialBroadcasts = runtimeStore.socialBroadcasts.slice(0, 80);
  }
  return record;
}

function addDirectoryToZip(zip: JSZip, dirPath: string, zipPrefix = '') {
  if (!fs.existsSync(dirPath)) return;
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    const relPath = zipPrefix ? `${zipPrefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      addDirectoryToZip(zip, fullPath, relPath);
    } else if (entry.isFile()) {
      zip.file(relPath, fs.readFileSync(fullPath));
    }
  }
}

// --- API ROUTES ---

app.get('/api/ping', (_req, res) => {
  res.json({ ok: true, status: 'ok', time: new Date().toISOString() });
});

app.get('/healthz', (_req, res) => {
  res.status(200).json({ ok: true, status: 'ok' });
});

app.get('/api/health', (_req, res) => {
  const heapStats = v8.getHeapStatistics();
  const mem = process.memoryUsage();
  res.json({
    status: 'ok',
    platform: 'HIMARA Marketplace & WordPress',
    sourceDomain: 'himara.cd',
    motherEmail: MOTHER_ADMIN_EMAIL,
    assistantConnected: Boolean(getGeminiClient()),
    memory: {
      configuredNodeHeapMb: 4096,
      heapLimitMb: Math.round(heapStats.heap_size_limit / (1024 * 1024)),
      heapUsedMb: Math.round(mem.heapUsed / (1024 * 1024)),
      rssMb: Math.round(mem.rss / (1024 * 1024)),
    },
    sourceBackupVerified: fs.existsSync(path.resolve(process.cwd(), 'wordpress/backup-himara-1-ai-studio/backup-snapshot.json')),
    wordpressKitReady: fs.existsSync(path.resolve(process.cwd(), 'wordpress/himara-theme/style.css')),
  });
});

app.get('/api/state', (_req, res) => {
  const {
    sessionSecret: _sec,
    adminPasswordHash: _h,
    adminPasswordSalt: _s,
    socialCredentials,
    vendorApplications,
    clientAccounts,
    ...safeStore
  } = runtimeStore;
  const safeVendors = vendorApplications.map(({ passwordHash: _vh, passwordSalt: _vs, ...rest }) => rest);
  const safeClients = (clientAccounts || []).map(({ passwordHash: _ch, passwordSalt: _cs, ...rest }) => rest);
  const envPasscodeSet = Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
  const creds = socialCredentials || {};
  res.json({
    ...safeStore,
    vendorApplications: safeVendors,
    clientAccounts: safeClients,
    clientsCount: safeClients.length,
    adminPasswordConfigured: envPasscodeSet || Boolean(_h && _s),
    socialChannelsConfigured: {
      webhook: Boolean((runtimeStore.socialWebhookUrl || process.env.SOCIAL_WEBHOOK_URL || '').trim().startsWith('http')),
      facebook: Boolean((creds.facebookPageId || process.env.FACEBOOK_PAGE_ID) && (creds.facebookPageAccessToken || process.env.FACEBOOK_PAGE_TOKEN)),
      instagram: Boolean((creds.instagramAccountId || process.env.INSTAGRAM_ACCOUNT_ID) && (creds.instagramAccessToken || process.env.INSTAGRAM_ACCESS_TOKEN)),
      linkedin: Boolean((creds.linkedinAuthorUrn || process.env.LINKEDIN_AUTHOR_URN) && (creds.linkedinAccessToken || process.env.LINKEDIN_ACCESS_TOKEN)),
      telegram: Boolean((creds.telegramBotToken || process.env.TELEGRAM_BOT_TOKEN) && (creds.telegramChatId || process.env.TELEGRAM_CHAT_ID)),
      tiktok: Boolean((creds.tiktokWebhookUrl || process.env.TIKTOK_WEBHOOK_URL || '').trim().startsWith('http')),
    },
  });
});

// --- EASY CLIENT ACCOUNT CREATION, PERSISTENT AUTH & PASSWORD RECOVERY ---

app.post('/api/clients/register', (req, res) => {
  const { fullName, email, phone, city, country, address, password, clientRegulationsAccepted } = req.body ?? {};
  const cleanName = String(fullName || '').trim();
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanPhone = String(phone || '').trim();
  const normPhone = normalizePhone(cleanPhone);
  const cleanPassword = String(password || '').trim();

  if (!cleanName || !cleanPhone || !cleanEmail || !cleanEmail.includes('@')) {
    res.status(400).json({ error: 'Nom complet, téléphone/WhatsApp et e-mail valide sont requis.' });
    return;
  }
  if (cleanPassword.length < 6) {
    res.status(400).json({ error: 'Choisissez un mot de passe d’au moins 6 caractères.' });
    return;
  }
  if (clientRegulationsAccepted !== true) {
    res.status(400).json({
      error:
        'Veuillez lire et cocher la case « J’ai lu et accepté le Règlement Clientèle HIMARA » avec la date et l’heure actualisées.',
    });
    return;
  }

  const existing = (runtimeStore.clientAccounts || []).find(
    (c) => c.email.toLowerCase() === cleanEmail || (normPhone.length >= 6 && normalizePhone(c.phone) === normPhone)
  );
  if (existing) {
    res.status(409).json({
      error: 'Un compte client existe déjà avec cet e-mail ou ce numéro. Utilisez l’onglet Se connecter.',
    });
    return;
  }

  const { hashHex, saltHex } = hashSecretScrypt(cleanPassword);
  const stamped = formatKinshasaDateTime(new Date());
  const clientRecord: RuntimeStore['clientAccounts'][number] = {
    id: `CLI-${Math.floor(1000 + Math.random() * 9000)}`,
    createdAt: stamped.iso,
    fullName: cleanName,
    email: cleanEmail,
    phone: cleanPhone,
    city: String(city || 'Kinshasa').trim(),
    country: String(country || 'République Démocratique du Congo').trim(),
    address: String(address || 'À préciser lors de la commande').trim(),
    passwordHash: hashHex,
    passwordSalt: saltHex,
    clientRegulationsAccepted: true,
    acceptedDate: stamped.dateFormatted,
    acceptedTime: stamped.timeFormatted,
  };

  if (!Array.isArray(runtimeStore.clientAccounts)) {
    runtimeStore.clientAccounts = [];
  }
  runtimeStore.clientAccounts.unshift(clientRecord);

  const clientToken = createSignedToken('client', clientRecord.id, getSessionSecret(runtimeStore));
  clientSessions.add(clientToken);

  const receipt = recordEmailNotification(
    'Accusé de réception',
    clientRecord.email,
    `Bienvenue chez HIMARA — Compte Client ${clientRecord.id} créé`,
    `Compte client activé pour ${clientRecord.fullName} le ${stamped.dateFormatted} à ${stamped.timeFormatted} (Règlement Clientèle v1.0 accepté).`
  );
  saveStore(runtimeStore);

  const { passwordHash: _ch, passwordSalt: _cs, ...safeClient } = clientRecord;
  res.status(201).json({ client: safeClient, clientToken, receipt });
});

app.post('/api/clients/login', (req, res) => {
  const rawIdentifier = String(req.body?.identifier || req.body?.email || '').trim();
  const identifier = rawIdentifier.toLowerCase();
  const normInputPhone = normalizePhone(rawIdentifier);
  const rawPassword = String(req.body?.password || '');
  const trimmedPassword = rawPassword.trim();

  if (!identifier || !trimmedPassword) {
    res.status(400).json({ error: 'E-mail/téléphone et mot de passe requis.' });
    return;
  }

  const match = (runtimeStore.clientAccounts || []).find(
    (c) =>
      c.email.toLowerCase() === identifier ||
      c.phone.toLowerCase() === identifier ||
      (normInputPhone.length >= 6 && normalizePhone(c.phone) === normInputPhone)
  );
  const passwordValid =
    match &&
    (verifySecretScrypt(trimmedPassword, match.passwordHash, match.passwordSalt) ||
      verifySecretScrypt(rawPassword, match.passwordHash, match.passwordSalt));

  if (!match || !passwordValid) {
    recordEmailNotification(
      'Notification de sécurité',
      MOTHER_ADMIN_EMAIL,
      'Échec de connexion Espace Client',
      `Tentative de connexion client infructueuse pour l’identifiant : ${identifier}.`
    );
    saveStore(runtimeStore);
    res.status(401).json({ error: 'Identifiant ou mot de passe client incorrect. Utilisez « Mot de passe oublié ? » si besoin.' });
    return;
  }

  const clientToken = createSignedToken('client', match.id, getSessionSecret(runtimeStore));
  clientSessions.add(clientToken);

  recordEmailNotification(
    'Notification de sécurité',
    match.email,
    'Connexion à votre compte Client HIMARA',
    `Session ouverte pour ${match.fullName} (${match.id}).`
  );
  saveStore(runtimeStore);

  const { passwordHash: _ch, passwordSalt: _cs, ...safeClient } = match;
  res.json({ client: safeClient, clientToken });
});

app.get('/api/clients/me', (req, res) => {
  const token = getBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Session client absente.' });
    return;
  }
  const clientId = verifySignedToken(token, 'client', getSessionSecret(runtimeStore));
  if (!clientId) {
    res.status(401).json({ error: 'Session client expirée ou invalide.' });
    return;
  }
  const match = (runtimeStore.clientAccounts || []).find((c) => c.id === clientId);
  if (!match) {
    res.status(404).json({ error: 'Compte client introuvable.' });
    return;
  }
  const { passwordHash: _ch, passwordSalt: _cs, ...safeClient } = match;
  res.json({ client: safeClient });
});

app.post('/api/clients/logout', (req, res) => {
  const token = getBearerToken(req);
  if (token) {
    clientSessions.delete(token);
  }
  res.json({ ok: true });
});

app.post('/api/clients/reset-password', (req, res) => {
  const cleanEmail = String(req.body?.email || '').trim().toLowerCase();
  const cleanPhone = normalizePhone(String(req.body?.phone || ''));
  const newPassword = String(req.body?.newPassword || '').trim();

  if (!cleanEmail || !cleanEmail.includes('@') || cleanPhone.length < 6) {
    res.status(400).json({ error: 'Saisissez votre e-mail et votre numéro de téléphone/WhatsApp enregistrés.' });
    return;
  }
  if (newPassword.length < 6) {
    res.status(400).json({ error: 'Le nouveau mot de passe doit contenir au moins 6 caractères.' });
    return;
  }

  const match = (runtimeStore.clientAccounts || []).find(
    (c) => c.email.toLowerCase() === cleanEmail && normalizePhone(c.phone) === cleanPhone
  );
  if (!match) {
    res.status(404).json({
      error: 'Aucun compte client trouvé avec cette paire e-mail + téléphone. Vérifiez vos coordonnées ou créez un compte.',
    });
    return;
  }

  const { hashHex, saltHex } = hashSecretScrypt(newPassword);
  match.passwordHash = hashHex;
  match.passwordSalt = saltHex;

  const clientToken = createSignedToken('client', match.id, getSessionSecret(runtimeStore));
  clientSessions.add(clientToken);

  recordEmailNotification(
    'Notification de sécurité',
    match.email,
    'Mot de passe Client HIMARA réinitialisé',
    `Le mot de passe du compte client ${match.id} a été renouvelé après vérification e-mail + téléphone.`
  );
  saveStore(runtimeStore);

  const { passwordHash: _ch, passwordSalt: _cs, ...safeClient } = match;
  res.json({ ok: true, client: safeClient, clientToken });
});

app.post('/api/admin/login', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (email !== MOTHER_ADMIN_EMAIL) {
    recordEmailNotification(
      'Notification de sécurité',
      MOTHER_ADMIN_EMAIL,
      'Tentative de connexion Admin refusée',
      `Tentative d'accès administrateur avec l'adresse : ${email || 'vide'}.`
    );
    saveStore(runtimeStore);
    res.status(403).json({
      error: `Accès réservé à l’adresse mère du site (${MOTHER_ADMIN_EMAIL}). Une alerte de sécurité a été enregistrée.`,
    });
    return;
  }

  const envPasscode = (process.env.ADMIN_PASSCODE || '').trim();
  if (envPasscode) {
    if (!password || !safeEqualStrings(password, envPasscode)) {
      recordEmailNotification(
        'Notification de sécurité',
        MOTHER_ADMIN_EMAIL,
        'Mot de passe administrateur incorrect',
        `Tentative de connexion Admin sur ${MOTHER_ADMIN_EMAIL} avec mot de passe invalide.`
      );
      saveStore(runtimeStore);
      res.status(401).json({ error: 'Mot de passe administrateur incorrect.' });
      return;
    }
  } else if (runtimeStore.adminPasswordHash && runtimeStore.adminPasswordSalt) {
    if (!password || !verifySecretScrypt(password, runtimeStore.adminPasswordHash, runtimeStore.adminPasswordSalt)) {
      recordEmailNotification(
        'Notification de sécurité',
        MOTHER_ADMIN_EMAIL,
        'Mot de passe administrateur incorrect',
        `Tentative de connexion Admin sur ${MOTHER_ADMIN_EMAIL} avec mot de passe invalide.`
      );
      saveStore(runtimeStore);
      res.status(401).json({ error: 'Mot de passe administrateur incorrect.' });
      return;
    }
  } else {
    if (password.trim().length < 6) {
      res.status(400).json({
        error: 'Première activation Admin : choisissez un mot de passe d’au moins 6 caractères.',
      });
      return;
    }
    const { hashHex, saltHex } = hashSecretScrypt(password);
    runtimeStore.adminPasswordHash = hashHex;
    runtimeStore.adminPasswordSalt = saltHex;
  }

  const token = crypto.randomBytes(24).toString('hex');
  adminSessions.add(token);

  const secAlert = recordEmailNotification(
    'Notification de sécurité',
    MOTHER_ADMIN_EMAIL,
    'Connexion au compte administrateur HIMARA',
    `Session administrateur ouverte sur HIMARA par ${MOTHER_ADMIN_EMAIL}.`
  );
  saveStore(runtimeStore);
  res.json({ ok: true, adminEmail: MOTHER_ADMIN_EMAIL, adminToken: token, securityReceipt: secAlert });
});

app.patch('/api/admin/settings', (req, res) => {
  const { socialWebhookUrl, openingAdTitle, openingAdVideoUrl, cloudStorageProvider, cloudStorageBucketUrl } = req.body ?? {};
  if (typeof socialWebhookUrl === 'string') {
    runtimeStore.socialWebhookUrl = socialWebhookUrl.trim();
  }
  if (typeof openingAdTitle === 'string' && openingAdTitle.trim()) {
    runtimeStore.openingAdTitle = openingAdTitle.trim();
  }
  if (typeof openingAdVideoUrl === 'string' && openingAdVideoUrl.trim()) {
    runtimeStore.openingAdVideoUrl = openingAdVideoUrl.trim();
  }
  if (typeof cloudStorageProvider === 'string' && cloudStorageProvider.trim()) {
    runtimeStore.cloudStorageProvider = cloudStorageProvider.trim();
  }
  if (typeof cloudStorageBucketUrl === 'string') {
    runtimeStore.cloudStorageBucketUrl = cloudStorageBucketUrl.trim();
  }
  recordEmailNotification(
    'Notification de sécurité',
    MOTHER_ADMIN_EMAIL,
    'Paramètres plateforme HIMARA mis à jour',
    'Mise à jour des paramètres publicitaires, stockage cloud ou webhook réseaux sociaux.'
  );
  saveStore(runtimeStore);
  res.json({ ok: true });
});

app.post('/api/admin/social-config', (req, res) => {
  const body = req.body ?? {};
  if (typeof body.socialWebhookUrl === 'string') {
    runtimeStore.socialWebhookUrl = body.socialWebhookUrl.trim();
  }
  if (!runtimeStore.socialCredentials) {
    runtimeStore.socialCredentials = {};
  }
  const fields: Array<keyof SocialCredentials> = [
    'facebookPageId',
    'facebookPageAccessToken',
    'instagramAccountId',
    'instagramAccessToken',
    'linkedinAuthorUrn',
    'linkedinAccessToken',
    'telegramBotToken',
    'telegramChatId',
    'tiktokWebhookUrl',
    'tiktokAccessToken',
  ];
  for (const key of fields) {
    if (typeof body[key] === 'string' && body[key].trim().length > 0) {
      runtimeStore.socialCredentials[key] = body[key].trim();
    }
  }
  if (body.clearChannel === 'facebook') {
    delete runtimeStore.socialCredentials.facebookPageId;
    delete runtimeStore.socialCredentials.facebookPageAccessToken;
  } else if (body.clearChannel === 'instagram') {
    delete runtimeStore.socialCredentials.instagramAccountId;
    delete runtimeStore.socialCredentials.instagramAccessToken;
  } else if (body.clearChannel === 'linkedin') {
    delete runtimeStore.socialCredentials.linkedinAuthorUrn;
    delete runtimeStore.socialCredentials.linkedinAccessToken;
  } else if (body.clearChannel === 'telegram') {
    delete runtimeStore.socialCredentials.telegramBotToken;
    delete runtimeStore.socialCredentials.telegramChatId;
  } else if (body.clearChannel === 'tiktok') {
    delete runtimeStore.socialCredentials.tiktokWebhookUrl;
    delete runtimeStore.socialCredentials.tiktokAccessToken;
  }

  recordEmailNotification(
    'Notification de sécurité',
    MOTHER_ADMIN_EMAIL,
    'Passerelles Réseaux Sociaux HIMARA mises à jour',
    'Configuration des API / webhooks réseaux sociaux enregistrée côté serveur.'
  );
  saveStore(runtimeStore);
  res.json({ ok: true });
});

app.post('/api/admin/social-test', async (req, res) => {
  const baseOrigin = `${req.protocol}://${req.get('host')}`;
  const customTitle = String(req.body?.title || 'HIMARA · Test de diffusion automatique multi-réseaux').trim();
  const socialRecord = await dispatchSocialBroadcast({
    title: customTitle,
    url: '/?section=boutique',
    description: 'Publication officielle depuis la marketplace HIMARA (livres, arts, sciences & commerce RDC/International).',
    category: 'Marketplace HIMARA',
    baseOrigin,
  });
  const receipt = recordEmailNotification(
    'Accusé de réception',
    MOTHER_ADMIN_EMAIL,
    `Test diffusion sociale : ${socialRecord.status}`,
    `Cibles : ${socialRecord.platforms.join(', ')}.`
  );
  saveStore(runtimeStore);
  res.status(201).json({ socialRecord, receipt });
});

app.get('/api/feed/rss.xml', (req, res) => {
  const siteOrigin = `${req.protocol}://${req.get('host')}`;
  const entries = [
    ...runtimeStore.customProducts.map((p) => ({
      id: p.id,
      title: p.title,
      link: `${siteOrigin}/?item=${encodeURIComponent(p.id)}`,
      description: `${p.subCategory} · ${p.priceCdf.toLocaleString('fr-FR')} CDF — ${p.description}`,
      category: p.categoryGroup,
      pubDate: new Date().toUTCString(),
    })),
    ...runtimeStore.upcomingWorks.map((u) => ({
      id: u.id,
      title: `À venir : ${u.title} (${u.creatorName})`,
      link: `${siteOrigin}/?section=auteurs`,
      description: `${u.category} · Sortie prévue : ${u.expectedRelease}. ${u.synopsis}`,
      category: u.category,
      pubDate: new Date(u.createdAt).toUTCString(),
    })),
    ...runtimeStore.authorSubmissions.map((a) => ({
      id: a.id,
      title: `Nouvelle œuvre : ${a.bookTitle} — ${a.authorName}`,
      link: `${siteOrigin}/?section=auteurs`,
      description: `${a.genre} (${a.format}). ${a.summary}`,
      category: a.genre,
      pubDate: new Date(a.createdAt).toUTCString(),
    })),
    ...runtimeStore.socialBroadcasts.map((s) => ({
      id: s.id,
      title: s.title,
      link: s.url.startsWith('http') ? s.url : `${siteOrigin}${s.url.startsWith('/') ? '' : '/'}${s.url}`,
      description: s.caption || s.title,
      category: 'HIMARA Publications',
      pubDate: new Date(s.createdAt).toUTCString(),
    })),
  ].slice(0, 40);

  const itemsXml = entries
    .map(
      (item) => `    <item>
      <guid isPermaLink="false">${escapeXml(item.id)}</guid>
      <title>${escapeXml(item.title)}</title>
      <link>${escapeXml(item.link)}</link>
      <category>${escapeXml(item.category)}</category>
      <description>${escapeXml(item.description)}</description>
      <pubDate>${escapeXml(item.pubDate)}</pubDate>
    </item>`
    )
    .join('\n');

  const rssXml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>HIMARA — Publications automatiques (himara.cd)</title>
    <link>${escapeXml(siteOrigin)}</link>
    <description>Flux officiel des livres, travaux scientifiques, œuvres artistiques et produits publiés sur HIMARA.</description>
    <language>fr</language>
    <atom:link href="${escapeXml(siteOrigin)}/api/feed/rss.xml" rel="self" type="application/rss+xml" />
${itemsXml}
  </channel>
</rss>`;

  res.setHeader('Content-Type', 'application/rss+xml; charset=utf-8');
  res.send(rssXml);
});

app.get('/api/feed/publications.json', (req, res) => {
  const siteOrigin = `${req.protocol}://${req.get('host')}`;
  const items = [
    ...runtimeStore.customProducts.map((p) => ({
      id: p.id,
      url: `${siteOrigin}/?item=${encodeURIComponent(p.id)}`,
      title: p.title,
      content_text: p.description,
      image: p.imageUrl.startsWith('http') ? p.imageUrl : `${siteOrigin}${p.imageUrl}`,
      tags: [p.categoryGroup, p.subCategory, p.origin],
      date_published: new Date().toISOString(),
    })),
    ...runtimeStore.socialBroadcasts.map((s) => ({
      id: s.id,
      url: s.url.startsWith('http') ? s.url : `${siteOrigin}${s.url.startsWith('/') ? '' : '/'}${s.url}`,
      title: s.title,
      content_text: s.caption || s.title,
      tags: s.platforms,
      date_published: s.createdAt,
    })),
  ].slice(0, 50);

  res.json({
    version: 'https://jsonfeed.org/version/1.1',
    title: 'HIMARA — Flux officiel des publications',
    home_page_url: siteOrigin,
    feed_url: `${siteOrigin}/api/feed/publications.json`,
    items,
  });
});

app.post('/api/newsletter', (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    res.status(400).json({ error: 'Adresse e-mail invalide.' });
    return;
  }
  if (!runtimeStore.newsletterEmails.includes(email)) {
    runtimeStore.newsletterEmails.push(email);
  }
  const receipt = recordEmailNotification(
    'Accusé de réception',
    email,
    'Inscription Newsletter HIMARA confirmée',
    `Adresse ${email} ajoutée à la lettre d'information HIMARA.`
  );
  saveStore(runtimeStore);
  res.status(201).json({ ok: true, totalSubscribers: runtimeStore.newsletterEmails.length, receipt });
});

app.post('/api/products', async (req, res) => {
  const {
    title,
    description,
    excerpt,
    audioExcerptUrl,
    videoExcerptUrl,
    isOfficialPublication,
    categoryGroup,
    subCategory,
    format,
    origin,
    priceCdf,
    stock,
    vendorName,
    vendorEmail,
    authorName,
    isbn,
    autoSocial,
    contractsAccepted,
  } = req.body ?? {};
  if (!title || !priceCdf) {
    res.status(400).json({ error: 'Titre et prix CDF requis.' });
    return;
  }
  if (contractsAccepted !== true) {
    res.status(400).json({
      error:
        'Validation obligatoire : veuillez lire et cocher « J’ai lu et accepté le contrat et règlement intérieur de HIMARA » (avec date et heure actualisées) avant de publier.',
    });
    return;
  }
  const resolvedCategory = String(categoryGroup || 'Produits congolais');
  const officialFlag =
    typeof isOfficialPublication === 'boolean'
      ? isOfficialPublication
      : resolvedCategory === 'Livres et culture' || resolvedCategory === 'Arts, Films & Musique';

  const newId = `prod-${Date.now()}`;
  const newProduct = {
    id: newId,
    sku: `HIMARA-${Math.floor(1000 + Math.random() * 9000)}`,
    title: String(title),
    description: String(description || 'Article publié sur la marketplace HIMARA.'),
    excerpt: excerpt ? String(excerpt) : String(description || ''),
    audioExcerptUrl: audioExcerptUrl ? String(audioExcerptUrl) : undefined,
    videoExcerptUrl: videoExcerptUrl ? String(videoExcerptUrl) : undefined,
    categoryGroup: resolvedCategory,
    subCategory: String(subCategory || 'Créations locales'),
    format: String(format || 'physique'),
    origin: String(origin || 'rdc'),
    priceCdf: Number(priceCdf),
    stock: Number(stock || 10),
    warehouseLocation: 'Vendeur vérifié · Kinshasa / En ligne',
    vendorId: 'shop-custom',
    vendorName: String(vendorName || 'Boutique Partenaire HIMARA'),
    authorName: authorName ? String(authorName) : undefined,
    isbn: isbn ? String(isbn) : undefined,
    imageUrl: '/legacy-assets/himara_creators_studio.jpg',
    isOfficialPublication: officialFlag,
    rating: 5.0,
    reviewCount: 0,
    specs: {
      Origine: origin === 'international' ? 'International' : 'RDC',
      Format: String(format || 'physique'),
    },
    reviews: [],
    likesCount: 0,
    isCustom: true,
  };
  runtimeStore.customProducts.unshift(newProduct);

  const receipt = recordEmailNotification(
    'Accusé de réception',
    vendorEmail || MOTHER_ADMIN_EMAIL,
    `Publication confirmée : ${newProduct.title}`,
    `Article ${newProduct.sku} (${newProduct.subCategory}) publié sur HIMARA.`
  );

  let socialRecord: SocialBroadcast | null = null;
  if (autoSocial !== false) {
    socialRecord = await dispatchSocialBroadcast({
      title: newProduct.title,
      url: `/?item=${newProduct.id}`,
      description: newProduct.description,
      category: `${newProduct.categoryGroup} · ${newProduct.subCategory}`,
      priceLabel: `${newProduct.priceCdf.toLocaleString('fr-FR')} CDF`,
      imageUrl: newProduct.imageUrl,
      baseOrigin: `${req.protocol}://${req.get('host')}`,
    });
  }

  saveStore(runtimeStore);
  res.status(201).json({ product: newProduct, receipt, socialRecord });
});

app.delete('/api/products/:id', (req, res) => {
  const { id } = req.params;
  const customIdx = runtimeStore.customProducts.findIndex((p) => p.id === id);
  if (customIdx !== -1) {
    const [removed] = runtimeStore.customProducts.splice(customIdx, 1);
    recordEmailNotification(
      'Notification de sécurité',
      MOTHER_ADMIN_EMAIL,
      `Article supprimé : ${removed.title}`,
      `L'article ${removed.id} a été retiré du catalogue.`
    );
    saveStore(runtimeStore);
    res.json({ ok: true, id });
    return;
  }

  if (!runtimeStore.deletedProductIds.includes(id)) {
    runtimeStore.deletedProductIds.push(id);
    recordEmailNotification(
      'Notification de sécurité',
      MOTHER_ADMIN_EMAIL,
      `Article retiré du catalogue : ${id}`,
      `Suppression effectuée depuis l'interface d'administration.`
    );
    saveStore(runtimeStore);
  }
  res.json({ ok: true, id });
});

app.post('/api/products/:id/like', (req, res) => {
  const { id } = req.params;
  const current = runtimeStore.productLikes[id] ?? 0;
  runtimeStore.productLikes[id] = current + 1;
  saveStore(runtimeStore);
  res.json({ id, likesCount: runtimeStore.productLikes[id] });
});

app.post('/api/products/:id/publish-social', async (req, res) => {
  const { id } = req.params;
  const { title, description, category, priceLabel, imageUrl, platforms } = req.body ?? {};
  const socialRecord = await dispatchSocialBroadcast({
    title: String(title || `Article HIMARA (${id})`),
    url: `/?item=${id}`,
    description: description ? String(description) : undefined,
    category: category ? String(category) : undefined,
    priceLabel: priceLabel ? String(priceLabel) : undefined,
    imageUrl: imageUrl ? String(imageUrl) : undefined,
    platforms,
    baseOrigin: `${req.protocol}://${req.get('host')}`,
  });
  const receipt = recordEmailNotification(
    'Accusé de réception',
    MOTHER_ADMIN_EMAIL,
    `Diffusion sociale déclenchée : ${socialRecord.title}`,
    `Cibles : ${socialRecord.platforms.join(', ')} — ${socialRecord.status}.`
  );
  saveStore(runtimeStore);
  res.status(201).json({ socialRecord, receipt });
});

app.post('/api/products/:id/reviews', (req, res) => {
  const { id } = req.params;
  const { author, email, rating, comment } = req.body ?? {};
  if (!author || !comment) {
    res.status(400).json({ error: 'Nom et commentaire requis.' });
    return;
  }
  const review = {
    id: `rev-${Date.now()}`,
    author: String(author),
    rating: Math.min(5, Math.max(1, Number(rating) || 5)),
    comment: String(comment),
    date: new Date().toISOString().slice(0, 10),
    verifiedPurchase: false,
  };
  if (!runtimeStore.productReviews[id]) {
    runtimeStore.productReviews[id] = [];
  }
  runtimeStore.productReviews[id].unshift(review);

  const receipt = recordEmailNotification(
    'Accusé de réception',
    email || MOTHER_ADMIN_EMAIL,
    `Commentaire publié sur l'article ${id}`,
    `Avis de ${review.author} (${review.rating}/5) enregistré.`
  );
  saveStore(runtimeStore);
  res.status(201).json({ review, receipt });
});

app.post('/api/upcoming', async (req, res) => {
  const { title, creatorName, category, expectedRelease, synopsis, email } = req.body ?? {};
  if (!title || !creatorName) {
    res.status(400).json({ error: 'Titre et nom de l’auteur/créateur requis.' });
    return;
  }
  const work: UpcomingWork = {
    id: `up-${Date.now()}`,
    title: String(title),
    creatorName: String(creatorName),
    category: String(category || 'Œuvre littéraire'),
    expectedRelease: String(expectedRelease || 'Prochainement'),
    synopsis: String(synopsis || ''),
    notifyCount: 1,
    createdAt: new Date().toISOString(),
  };
  runtimeStore.upcomingWorks.unshift(work);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    email || MOTHER_ADMIN_EMAIL,
    `Annonce d'œuvre à venir publiée : ${work.title}`,
    `Sortie prévue : ${work.expectedRelease}.`
  );
  const socialRecord = await dispatchSocialBroadcast({
    title: `À venir sur HIMARA : ${work.title}`,
    url: '/?section=auteurs',
    description: `${work.creatorName} · Sortie prévue : ${work.expectedRelease}. ${work.synopsis}`,
    category: work.category,
    baseOrigin: `${req.protocol}://${req.get('host')}`,
  });
  saveStore(runtimeStore);
  res.status(201).json({ work, receipt, socialRecord });
});

app.post('/api/upcoming/:id/notify', (req, res) => {
  const { id } = req.params;
  const { email } = req.body ?? {};
  const target = runtimeStore.upcomingWorks.find((u) => u.id === id);
  if (!target) {
    res.status(404).json({ error: 'Annonce introuvable.' });
    return;
  }
  target.notifyCount += 1;
  const receipt = recordEmailNotification(
    'Accusé de réception',
    email || MOTHER_ADMIN_EMAIL,
    `Alerte de sortie activée : ${target.title}`,
    `Vous serez informé dès la disponibilité de « ${target.title} ».`
  );
  saveStore(runtimeStore);
  res.json({ work: target, receipt });
});

app.post('/api/orders', (req, res) => {
  const {
    customerName,
    customerPhone,
    customerEmail,
    shippingZone,
    shippingAddress,
    paymentMethodId,
    paymentMethodLabel,
    contractsAccepted,
    clientRegulationsAccepted,
    currency,
    items,
  } = req.body ?? {};

  if (!customerName || !customerPhone || !Array.isArray(items) || items.length === 0) {
    res.status(400).json({ error: 'Veuillez renseigner votre nom, téléphone et au moins un article.' });
    return;
  }

  if (contractsAccepted !== true || clientRegulationsAccepted !== true) {
    res.status(400).json({
      error:
        'Validation impossible : vous devez lire et cocher la case d’acceptation du Règlement Clientèle, du Contrat et des Statuts de HIMARA (actualisé heure et date) avant d’acheter.',
    });
    return;
  }

  const allDigital = items.every(
    (it: { format?: string }) =>
      it.format === 'numerique' || it.format === 'audio' || it.format === 'service' || it.format === 'billet'
  );
  const zone: 'Kinshasa' | 'Provinces RDC' | 'International' =
    shippingZone === 'Provinces RDC' || shippingZone === 'International' ? shippingZone : 'Kinshasa';

  const shippingFeeCdf = allDigital ? 0 : zone === 'Kinshasa' ? 5000 : zone === 'Provinces RDC' ? 18000 : 45000;
  let subtotalCdf = 0;
  let commissionCdf = 0;

  for (const it of items as Array<{
    unitPriceCdf: number;
    quantity: number;
    commissionRatePercent?: number;
  }>) {
    const lineTotal = Number(it.unitPriceCdf) * Number(it.quantity);
    const rate = it.commissionRatePercent === 18 ? 18 : 12;
    subtotalCdf += lineTotal;
    commissionCdf += Math.round((lineTotal * rate) / 100);
  }
  const netVendorRevenueCdf = Math.max(0, subtotalCdf - commissionCdf);

  const nowStamped = formatKinshasaDateTime(new Date());
  const orderSeq = Math.floor(1000 + Math.random() * 9000);
  const year = new Date().getFullYear();
  const orderId = `HIM-${year}-${orderSeq}`;
  const receiptNumber = `REC-${year}-${orderSeq}`;
  const rightsCertificateCode = `HIM-DROITS-${year}-${Math.floor(10000 + Math.random() * 89999)}`;

  const order = {
    id: orderId,
    receiptNumber,
    createdAt: nowStamped.iso,
    orderDateFormatted: nowStamped.dateFormatted,
    orderTimeFormatted: nowStamped.timeFormatted,
    customerName: String(customerName),
    customerPhone: String(customerPhone),
    customerEmail: String(customerEmail || ''),
    shippingZone: zone,
    shippingAddress: allDigital ? 'Livraison numérique / Billet QR sécurisé' : String(shippingAddress || 'À confirmer'),
    shippingFeeCdf,
    paymentMethodId: String(paymentMethodId || 'cod_kinshasa'),
    paymentMethodLabel: String(paymentMethodLabel || 'Paiement à la livraison'),
    paymentStatus:
      paymentMethodId === 'cod_kinshasa'
        ? 'Paiement à la livraison'
        : paymentMethodId === 'bank_reference' || paymentMethodId === 'intl_wire' || paymentMethodId === 'remittance_intl'
        ? 'Référence soumise'
        : 'En attente de validation',
    orderStatus: allDigital ? 'Livraison numérique prête' : 'En préparation',
    trackingNumber: `HIM-TRK-${Math.floor(10000 + Math.random() * 89999)}`,
    vendorPhone: '+243980101075',
    vendorRccmNif: 'CD/KIN/HIMARA-2026',
    vendorAddress: 'Kinshasa, RDC — www.himara.com / himara.cd',
    currency: String(currency || 'CDF'),
    items,
    subtotalCdf,
    commissionCdf,
    netVendorRevenueCdf,
    contractsAccepted: true,
    clientRegulationsAccepted: true,
    contractsAcceptedAt: nowStamped.iso,
    rightsCertificateCode,
    totalCdf: subtotalCdf + shippingFeeCdf,
  };

  runtimeStore.orders.unshift(order);

  const buyerReceipt = recordEmailNotification(
    'Accusé de réception',
    order.customerEmail || MOTHER_ADMIN_EMAIL,
    `Reçu Client ${receiptNumber} · Commande ${order.id} (${nowStamped.dateFormatted} à ${nowStamped.timeFormatted})`,
    `Commande de ${order.customerName} (${order.totalCdf.toLocaleString('fr-FR')} CDF) validée avec acceptation du Règlement Clientèle & Contrats.`
  );
  const saleNotification = recordEmailNotification(
    'Notification de vente',
    MOTHER_ADMIN_EMAIL,
    `Nouvelle vente HIMARA : ${order.id} (Reçu ${receiptNumber})`,
    `Montant : ${order.totalCdf.toLocaleString('fr-FR')} CDF · Part créateur/vendeur : ${netVendorRevenueCdf.toLocaleString('fr-FR')} CDF · Commission HIMARA : ${commissionCdf.toLocaleString('fr-FR')} CDF.`
  );

  saveStore(runtimeStore);
  res.status(201).json({ order, buyerReceipt, saleNotification });
});

// --- FACILITATED VENDOR WITHDRAWALS (RETRAITS) ---

app.post('/api/withdrawals', (req, res) => {
  const { vendorName, ownerEmail, payoutMethod, accountDestination, amountCdf } = req.body ?? {};
  const amount = Number(amountCdf);
  if (!vendorName || !payoutMethod || !accountDestination || Number.isNaN(amount) || amount < 1000) {
    res.status(400).json({ error: 'Boutique, moyen de retrait, compte/numéro et montant (>= 1 000 CDF) requis.' });
    return;
  }

  const record: WithdrawalRecord = {
    id: `RET-${new Date().getFullYear()}-${Math.floor(100 + Math.random() * 899)}`,
    createdAt: new Date().toISOString(),
    vendorName: String(vendorName),
    ownerEmail: String(ownerEmail || MOTHER_ADMIN_EMAIL),
    payoutMethod: String(payoutMethod),
    accountDestination: String(accountDestination),
    amountCdf: amount,
    status: 'En attente',
    referenceCode: `HIM-PAY-${Math.floor(10000 + Math.random() * 89999)}`,
  };

  runtimeStore.withdrawals.unshift(record);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    record.ownerEmail,
    `Demande de retrait ${record.id} enregistrée`,
    `Retrait de ${record.amountCdf.toLocaleString('fr-FR')} CDF vers ${record.payoutMethod} (${record.accountDestination}).`
  );
  saveStore(runtimeStore);
  res.status(201).json({ withdrawal: record, receipt });
});

app.patch('/api/admin/withdrawals/:id', (req, res) => {
  const { id } = req.params;
  const { status } = req.body ?? {};
  if (!['En attente', 'Approuvé & Transféré', 'Rejeté'].includes(status)) {
    res.status(400).json({ error: 'Statut de retrait invalide.' });
    return;
  }
  const target = runtimeStore.withdrawals.find((w) => w.id === id);
  if (!target) {
    res.status(404).json({ error: 'Demande de retrait introuvable.' });
    return;
  }
  target.status = status;
  recordEmailNotification(
    'Notification de sécurité',
    target.ownerEmail || MOTHER_ADMIN_EMAIL,
    `Retrait ${target.id} : ${status}`,
    `Montant ${target.amountCdf.toLocaleString('fr-FR')} CDF (${target.payoutMethod}).`
  );
  saveStore(runtimeStore);
  res.json({ withdrawal: target });
});

// --- FOUNDATIONS DIRECTORY & LINKS ---

app.get('/api/foundations', (_req, res) => {
  res.json({ foundations: runtimeStore.foundations });
});

app.post('/api/foundations', async (req, res) => {
  const { name, category, countryOrCity, url, description, addedBy } = req.body ?? {};
  const cleanUrl = String(url || '').trim();
  if (!name || !cleanUrl || (!cleanUrl.startsWith('http://') && !cleanUrl.startsWith('https://'))) {
    res.status(400).json({ error: 'Nom de la fondation et lien valide (https://...) requis.' });
    return;
  }

  const entry: FoundationEntry = {
    id: `fond-${Date.now()}`,
    name: String(name).trim(),
    category: String(category || 'Culture, Éducation & Solidarité'),
    countryOrCity: String(countryOrCity || 'RDC & International'),
    url: cleanUrl,
    description: String(description || 'Fondation partenaire référencée sur HIMARA.'),
    addedBy: String(addedBy || MOTHER_ADMIN_EMAIL),
    createdAt: new Date().toISOString(),
  };

  runtimeStore.foundations.unshift(entry);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    entry.addedBy,
    `Fondation ajoutée : ${entry.name}`,
    `Lien officiel ${entry.url} publié dans l’espace Fondations HIMARA.`
  );
  const socialRecord = await dispatchSocialBroadcast({
    title: `Fondation partenaire HIMARA : ${entry.name}`,
    url: '/?section=fondations',
    description: `${entry.category} (${entry.countryOrCity}) — ${entry.description}`,
    category: entry.category,
    baseOrigin: `${req.protocol}://${req.get('host')}`,
  });
  saveStore(runtimeStore);
  res.status(201).json({ foundation: entry, receipt, socialRecord });
});

app.delete('/api/foundations/:id', (req, res) => {
  const { id } = req.params;
  const idx = runtimeStore.foundations.findIndex((f) => f.id === id);
  if (idx === -1) {
    res.status(404).json({ error: 'Fondation introuvable.' });
    return;
  }
  const [removed] = runtimeStore.foundations.splice(idx, 1);
  recordEmailNotification(
    'Notification de sécurité',
    MOTHER_ADMIN_EMAIL,
    `Fondation retirée : ${removed.name}`,
    `Le lien ${removed.url} a été supprimé de l’annuaire Fondations.`
  );
  saveStore(runtimeStore);
  res.json({ ok: true, id });
});

// --- DOWNLOADABLE REGULATIONS, CONTRACTS & STATUTES OF HIMARA ---

app.get('/api/documents/reglement-et-contrats', (_req, res) => {
  const content = [
    '====================================================================',
    'HIMARA — RÈGLEMENT GÉNÉRAL, CONTRAT DE PARTENARIAT & CGV (ADAPTÉ)',
    'Source officielle : https://himara.cd | https://www.himara.com',
    'Fondateur : Fabrice MWEPU | Contact : +243980101075 | baki37124@gmail.com | himaraa001@gmail.com',
    '====================================================================',
    '',
    'ARTICLE 1 — CHAMPS D’ACTIVITÉ COUVERTS & ACCEPTATION OBLIGATOIRE',
    'Le présent Règlement et Contrat régit toutes les activités officielles de HIMARA :',
    '  - Édition et vente de livres physiques, numériques (PDF/EPUB) et audio (dont NDOTO « RÊVE ») ;',
    '  - Dépôt et diffusion de travaux scientifiques (TFC, Mémoires, DEA, Thèses, Articles) ;',
    '  - Œuvres des artistes : films, documentaires, musique, peinture, dessin, illustration, sculpture ;',
    '  - Métiers d’art et savoir-faire : maîtres cordonniers, maroquiniers, artisans et producteurs RDC ;',
    '  - Billetterie d’événements culturels, concerts, projections et conférences ;',
    '  - Commerce électronique général national (RDC) et international (Mode, Électronique, B2B).',
    'Toute publication, ouverture de boutique ou validation de commande exige la lecture préalable du PDF officiel et la validation datée et horodatée.',
    '',
    'ARTICLE 2 — FORMULAIRE DE PARTENARIAT (v1.1) & COMMISSIONS (12 % ET 18 %)',
    '- Formule Standard (12 %) : Auteurs, chercheurs, artistes, cinéastes, musiciens, cordonniers, peintres, dessinateurs, artisans, organisateurs d’événements culturels et producteurs RDC conservent 88 % du montant éligible.',
    '- Formule Premium (18 %) : Entreprises commerciales, distributeurs, électronique, importations internationales et services B2B conservent 82 % du montant éligible.',
    '- Tout partenaire remplit en ligne le Formulaire de vente et de partenariat (v1.1) avec ses coordonnées, N° RCCM/Id.Nat/NIF, pays de livraison, monnaie (CDF/USD) et zone (RDC / International), et télécharge immédiatement sa copie remplie.',
    '',
    'ARTICLE 3 — PROTECTION DES DROITS D’AUTEUR & TRAÇABILITÉ',
    'Chaque œuvre littéraire (ex. NDOTO « RÊVE », ISBN 9786630624892), film, documentaire, album musical, peinture, dessin, travail scientifique (TFC, Mémoire, DEA, Thèse, Article) ou création artisanale reste la propriété intellectuelle exclusive de son créateur.',
    'La reproduction non autorisée, le piratage, le partage illégal de fichiers numériques ou la contrefaçon entraînent la suspension immédiate du compte et des poursuites conformément aux lois de la RDC et aux conventions internationales.',
    'Un code de certificat et de traçabilité des droits (HIM-DROITS-...) est émis automatiquement sur chaque commande validée.',
    '',
    'ARTICLE 4 — PAIEMENTS FACILITÉS, REÇU CLIENT HORODATÉ & RETRAITS',
    'Les paiements nationaux RDC (M-Pesa, Airtel Money, Orange Money, Afrimoney, virement bancaire RDC, livraison Kinshasa) et internationaux (Visa/Mastercard, PayPal, SEPA/SWIFT, Ria/WU) sont séparés. Chaque achat génère un Reçu Client officiel comportant la date et l’heure actualisées obligatoires.',
    '',
    'ARTICLE 5 — BILLETTERIE ÉVÉNEMENTS, FONDATIONS, LIVRAISONS & LITIGES',
    'Les billets d’événements sont nominatifs et contrôlés par code de commande. Les réclamations et retours s’appuient sur le Reçu Client et le Règlement Clientèle v1.0 (+243980101075 / baki37124@gmail.com / himaraa001@gmail.com).',
    '',
    'Fait à Kinshasa (République Démocratique du Congo) — HIMARA.',
  ].join('\n');

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="HIMARA-Reglement-et-Contrats.txt"');
  res.send(content);
});

app.get('/api/documents/reglement-clientele', (_req, res) => {
  const content = [
    '====================================================================',
    'HIMARA — RÈGLEMENT CLIENTÈLE (VERSION 1.0 · ACHETEURS)',
    '« Acheter en confiance, du Congo vers le monde »',
    'Plateforme : https://himara.cd | https://www.himara.com',
    'Contact clientèle : +243980101075 | himaraa001@gmail.com | baki37124@gmail.com',
    '====================================================================',
    '',
    'Ce règlement s’applique à tout acheteur consultant ou commandant sur HIMARA (livres physiques/numériques/audio, TFC/mémoires/thèses, œuvres d’art, chaussures/maroquinerie de cordonniers, billets d’événements, électronique, mode et produits congolais/internationaux).',
    '- Création facile de compte Client avec données exactes (nom, téléphone, e-mail, adresse) et protection des identifiants.',
    '- Transparence des prix en CDF / USD, séparation claire des paiements RDC et Internationaux, et frais de livraison affichés avant validation.',
    '- Validation obligatoire avec date et heure actualisées avant de finaliser tout achat.',
    '- Délivrance immédiate d’un Reçu Client officiel (N° reçu, date & heure actualisées, vendeur, client, détail, total payé, référence) faisant foi en cas de retour, remboursement ou réclamation.',
    '- Interdiction de toute commande fictive, faux avis ou produit illicite/contrefait.',
    '- Droit applicable : droit congolais (juridictions de Kinshasa après recherche de solution amiable écrite), sous réserve des règles impératives du pays de l’acheteur international.',
  ].join('\n');

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="HIMARA-Reglement-Clientele.txt"');
  res.send(content);
});

app.get('/api/documents/statuts-himara', (_req, res) => {
  const content = [
    '====================================================================',
    'STATUTS OFFICIELS DE LA PLATEFORME HIMARA',
    '« Bienvenue chez Himara, l’Okapi du monde »',
    'Source officielle : https://himara.cd | https://www.himara.com',
    'Fondateur : Fabrice MWEPU | Tél/WhatsApp : +243980101075 | baki37124@gmail.com',
    '====================================================================',
    '',
    'TITRE I — DÉNOMINATION, SIÈGE ET IDENTITÉ',
    'Article 1 : Il est institué sous la dénomination « HIMARA » une plateforme congolaise et internationale d’édition, de publication culturelle et scientifique, de promotion des arts et métiers, et de commerce électronique multivendeur.',
    'Article 2 : Le siège opérationnel principal est établi à Kinshasa, République Démocratique du Congo, avec rayonnement dans les provinces de la RDC et à l’international.',
    'Article 3 : L’emblème identitaire de HIMARA est l’Okapi, symbole d’unicité, d’intégrité et de richesse du Bassin du Congo (« Himara, l’Okapi du monde »).',
    '',
    'TITRE II — MISSIONS ET CHAMPS D’ACTION',
    'Article 4 : HIMARA a pour missions :',
    '  1. L’édition, la publication et la commercialisation de livres physiques, numériques et audio (y compris les travaux scientifiques : TFC, Mémoires, DEA, Thèses, Articles).',
    '  2. La valorisation des artistes, cinéastes, musiciens, documentaristes, cordonniers, peintres, dessinateurs, sculpteurs et artisans.',
    '  3. L’organisation et la billetterie d’événements culturels, projections, concerts, vernissages et conférences.',
    '  4. Le commerce électronique national (RDC) et international des produits locaux et importés avec Reçu Client officiel horodaté.',
    '  5. Le soutien aux fondations éducatives, culturelles et environnementales via l’annuaire dédié Fondations.',
    '',
    'TITRE III — GOUVERNANCE, TRANSPARENCE ET ÉTHIQUE',
    'Article 5 : La gouvernance administrative est rattachée au fondateur Fabrice MWEPU et à l’adresse mère officielle baki37124@gmail.com (support himaraa001@gmail.com).',
    'Article 6 : Toute transaction est soumise aux barèmes officiels transparents (Formule Standard 12 % & Formule Premium 18 %) avec calcul direct des revenus et protection des droits des auteurs, artistes et vendeurs.',
    '',
    'TITRE IV — HÉBERGEMENT, DROITS TECHNIQUES & RÉVISION',
    'Article 7 : HIMARA démarre sur une infrastructure initiale sans frais (domaine de lancement évolutif) et s’engage formellement auprès de son hébergeur à régler les droits d’hébergement, le domaine himara.cd et les redevances techniques dès le début de la perception effective des revenus commerciaux.',
    'Article 8 : Les présents Statuts sont publics et librement téléchargeables depuis la plateforme himara.cd.',
  ].join('\n');

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="HIMARA-Statuts-Officiels.txt"');
  res.send(content);
});

app.get('/api/documents/engagement-hebergeur', (_req, res) => {
  const content = [
    '====================================================================',
    'HIMARA — ENGAGEMENT OFFICIEL ENVERS L’HÉBERGEUR & PARTENAIRES TECHNIQUES',
    '« Bienvenue chez Himara, l’Okapi du monde » · Source : https://himara.cd',
    'Fondateur : Fabrice MWEPU | Tél/WhatsApp : +243980101075 | baki37124@gmail.com',
    '====================================================================',
    '',
    'OBJET : Accord de lancement et règlement des droits d’hébergement à réception des revenus',
    '',
    '1. PHASE DE DÉMARRAGE INITIALE (AVANT PERCEPTION DES REVENUS)',
    'La plateforme HIMARA (édition de livres, œuvres scientifiques, arts, métiers d’art, billetterie et commerce électronique RDC/International) débute son déploiement en ligne sur un environnement initial gratuit / d’amorçage afin de permettre la mise en ligne du catalogue, des boutiques et des moyens de paiement sécurisés.',
    '',
    '2. DÉCLENCHEUR DE PAIEMENT DES DROITS D’HÉBERGEMENT',
    'Le fondateur Fabrice MWEPU et l’administration HIMARA (baki37124@gmail.com) déclarent et garantissent que le paiement effectif des droits d’hébergement serveur (mémoire RAM haute capacité), du nom de domaine professionnel himara.cd et des services techniques associés débutera dès que la plateforme commencera à percevoir ses premiers revenus commerciaux réels.',
    '',
    '3. TRANSPARENCE FINANCIÈRE & TRAÇABILITÉ',
    '- Chaque commande validée sur HIMARA génère un Reçu Client horodaté et calcule automatiquement les commissions officielles (12 % et 18 %) et les parts nettes (88 % et 82 %).',
    '- Un rapport comptable CSV horodaté est généré en temps réel dans l’espace Administration.',
    '- Les droits dus à l’hébergeur sont honorés prioritairement sur les premiers encaissements confirmés (Mobile Money RDC, virements bancaires ou passerelles internationales).',
    '',
    'Fait à Kinshasa (RDC) pour valoir engagement officiel auprès de notre hébergeur.',
    'Signataire : Fabrice MWEPU — Fondateur de HIMARA (+243980101075 / baki37124@gmail.com).',
  ].join('\n');

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="HIMARA-Engagement-Hebergeur-et-Droits.txt"');
  res.send(content);
});

app.patch('/api/orders/:id/cancel', (req, res) => {
  const { id } = req.params;
  const target = runtimeStore.orders.find((o) => o.id === id);
  if (!target) {
    res.status(404).json({ error: 'Commande introuvable.' });
    return;
  }
  target.orderStatus = 'Annulée par le client';
  recordEmailNotification(
    'Notification de sécurité',
    target.customerEmail || MOTHER_ADMIN_EMAIL,
    `Annulation de commande ${target.id}`,
    `La commande ${target.id} a été annulée par le client.`
  );
  saveStore(runtimeStore);
  res.json({ order: target });
});

app.get('/api/export/financial-report.csv', (_req, res) => {
  const headers =
    'Commande,Date,Client,Zone,ModePaiement,StatutCommande,TotalCDF,CommissionHIMARACDF,RevenuNetCreateurCDF,CertificatDroits';
  const rows = runtimeStore.orders.map((o) => {
    const comm = o.commissionCdf ?? Math.round((o.totalCdf * runtimeStore.commissionRatePercent) / 100);
    const net = o.netVendorRevenueCdf ?? Math.max(0, o.totalCdf - comm);
    return `"${o.id}","${o.createdAt}","${o.customerName}","${o.shippingZone}","${o.paymentMethodLabel}","${o.orderStatus}",${o.totalCdf},${comm},${net},"${o.rightsCertificateCode || ''}"`;
  });
  const csv = [headers, ...rows].join('\n');
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="himara-rapport-financier.csv"');
  res.send(csv);
});

app.post('/api/vendors/apply', (req, res) => {
  const {
    shopName,
    ownerName,
    category,
    city,
    country,
    address,
    phone,
    email,
    rccmIdNatNif,
    shopIdentifier,
    description,
    deliveryCountries,
    acceptedPayments,
    mainCurrency,
    salesZone,
    formulaRate,
    representativeName,
    password,
    contractsAccepted,
  } = req.body ?? {};
  if (!shopName || !ownerName || !phone) {
    res.status(400).json({ error: 'Raison sociale / boutique, représentant légal et téléphone requis.' });
    return;
  }
  if (contractsAccepted !== true) {
    res.status(400).json({
      error:
        'Validation obligatoire : veuillez lire le Contrat & Règlement intérieur de HIMARA puis cocher la case d’acceptation (date et heure actualisées).',
    });
    return;
  }

  const pwdFields =
    typeof password === 'string' && password.trim().length > 0
      ? (() => {
          const { hashHex, saltHex } = hashSecretScrypt(password.trim());
          return { passwordHash: hashHex, passwordSalt: saltHex };
        })()
      : {};

  const nowStamped = formatKinshasaDateTime(new Date());
  const cleanShopId =
    String(shopIdentifier || '').trim() ||
    String(shopName)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') ||
    `boutique-${Math.floor(100 + Math.random() * 900)}`;

  const resolvedFormula: 12 | 18 = Number(formulaRate) === 18 ? 18 : 12;

  const application: RuntimeStore['vendorApplications'][number] = {
    id: `VND-${Math.floor(100 + Math.random() * 900)}`,
    createdAt: nowStamped.iso,
    shopName: String(shopName).trim(),
    ownerName: String(ownerName).trim(),
    category: String(category || 'Professionnels'),
    city: String(city || 'Kinshasa').trim(),
    country: String(country || 'République Démocratique du Congo').trim(),
    address: String(address || '').trim(),
    phone: String(phone).trim(),
    email: String(email || '').trim().toLowerCase(),
    rccmIdNatNif: String(rccmIdNatNif || '').trim(),
    shopIdentifier: cleanShopId,
    description: String(description || '').trim(),
    deliveryCountries: String(deliveryCountries || 'RDC & International').trim(),
    acceptedPayments: String(acceptedPayments || 'Mobile Money RDC, Virement bancaire, Cartes/PayPal International').trim(),
    mainCurrency: mainCurrency === 'USD' || mainCurrency === 'Autre' ? mainCurrency : 'CDF',
    salesZone:
      salesZone === 'RDC' || salesZone === 'International' ? salesZone : 'RDC + International',
    formulaRate: resolvedFormula,
    representativeName: String(representativeName || ownerName).trim(),
    contractsAccepted: true,
    acceptedDate: nowStamped.dateFormatted,
    acceptedTime: nowStamped.timeFormatted,
    acceptedAtIso: nowStamped.iso,
    ...pwdFields,
    status: 'En attente',
  };

  runtimeStore.vendorApplications.unshift(application);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    application.email || MOTHER_ADMIN_EMAIL,
    `Formulaire de Partenariat ${application.id} reçu : ${application.shopName}`,
    `Dossier ${application.id} (Formule ${resolvedFormula} %) validé et horodaté le ${nowStamped.dateFormatted} à ${nowStamped.timeFormatted}.`
  );
  saveStore(runtimeStore);
  const { passwordHash: _vh, passwordSalt: _vs, ...safeApplication } = application;
  res.status(201).json({ application: safeApplication, receipt });
});

app.post('/api/vendors/login', (req, res) => {
  const rawIdentifier = String(req.body?.identifier || req.body?.email || '').trim();
  const identifier = rawIdentifier.toLowerCase();
  const normInputPhone = normalizePhone(rawIdentifier);
  const password = String(req.body?.password || '').trim();

  if (!identifier || !password) {
    res.status(400).json({ error: 'E-mail/identifiant boutique et mot de passe requis.' });
    return;
  }

  const vendor = runtimeStore.vendorApplications.find(
    (v) =>
      v.email.toLowerCase() === identifier ||
      (v.shopIdentifier || '').toLowerCase() === identifier ||
      v.phone.toLowerCase() === identifier ||
      (normInputPhone.length >= 6 && normalizePhone(v.phone) === normInputPhone)
  );

  if (!vendor || !vendor.passwordHash || !vendor.passwordSalt || !verifySecretScrypt(password, vendor.passwordHash, vendor.passwordSalt)) {
    recordEmailNotification(
      'Notification de sécurité',
      MOTHER_ADMIN_EMAIL,
      'Tentative de connexion Vendeur échouée',
      `Échec d’authentification vendeur pour : ${identifier}.`
    );
    saveStore(runtimeStore);
    res.status(401).json({ error: 'Identifiant boutique ou mot de passe vendeur incorrect.' });
    return;
  }

  const vendorToken = createSignedToken('vendor', vendor.id, getSessionSecret(runtimeStore));
  vendorSessions.add(vendorToken);

  recordEmailNotification(
    'Notification de sécurité',
    vendor.email || MOTHER_ADMIN_EMAIL,
    `Connexion Espace Vendeur : ${vendor.shopName}`,
    `Session partenaire ouverte pour ${vendor.shopName} (${vendor.id}).`
  );
  saveStore(runtimeStore);
  const { passwordHash: _vh, passwordSalt: _vs, ...safeVendor } = vendor;
  res.json({ vendor: safeVendor, vendorToken });
});

app.get('/api/vendors/me', (req, res) => {
  const token = getBearerToken(req);
  if (!token) {
    res.status(401).json({ error: 'Session vendeur absente.' });
    return;
  }
  const vendorId = verifySignedToken(token, 'vendor', getSessionSecret(runtimeStore));
  if (!vendorId) {
    res.status(401).json({ error: 'Session vendeur expirée ou invalide.' });
    return;
  }
  const vendor = runtimeStore.vendorApplications.find((v) => v.id === vendorId);
  if (!vendor) {
    res.status(404).json({ error: 'Boutique vendeur introuvable.' });
    return;
  }
  const { passwordHash: _vh, passwordSalt: _vs, ...safeVendor } = vendor;
  res.json({ vendor: safeVendor });
});

app.patch('/api/admin/vendors/:id/status', (req, res) => {
  const { id } = req.params;
  const { status } = req.body ?? {};
  if (!['Actif', 'En attente', 'Suspendu'].includes(status)) {
    res.status(400).json({ error: 'Statut invalide.' });
    return;
  }
  const target = runtimeStore.vendorApplications.find((v) => v.id === id);
  if (!target) {
    res.status(404).json({ error: 'Dossier vendeur introuvable.' });
    return;
  }
  target.status = status;
  recordEmailNotification(
    'Notification de sécurité',
    target.email || MOTHER_ADMIN_EMAIL,
    `Statut boutique mis à jour : ${target.shopName} (${status})`,
    `Décision administrative enregistrée sur le dossier ${target.id}.`
  );
  saveStore(runtimeStore);
  res.json({ application: target });
});

app.patch('/api/admin/commission', (req, res) => {
  const rate = Number(req.body?.commissionRatePercent);
  if (Number.isNaN(rate) || rate < 0 || rate > 40) {
    res.status(400).json({ error: 'Le taux de commission doit être compris entre 0 % et 40 %.' });
    return;
  }
  runtimeStore.commissionRatePercent = rate;
  recordEmailNotification(
    'Notification de sécurité',
    MOTHER_ADMIN_EMAIL,
    `Taux de commission modifié (${rate} %)`,
    `Le barème de commission marketplace a été ajusté à ${rate} %.`
  );
  saveStore(runtimeStore);
  res.json({ commissionRatePercent: rate });
});

app.post('/api/authors/submit', async (req, res) => {
  const { authorName, bookTitle, genre, serviceType, format, email, phone, summary, contractsAccepted } =
    req.body ?? {};
  if (!authorName || !bookTitle || !phone) {
    res.status(400).json({ error: 'Auteur, titre de l’œuvre et contact requis.' });
    return;
  }
  if (contractsAccepted !== true) {
    res.status(400).json({
      error:
        'Veuillez lire le Contrat et Règlement intérieur de HIMARA puis cocher la case d’acceptation (actualisé date et heure) avant publication.',
    });
    return;
  }

  const nowStamped = formatKinshasaDateTime(new Date());
  const submission = {
    id: `PUB-${Math.floor(100 + Math.random() * 900)}`,
    createdAt: nowStamped.iso,
    authorName: String(authorName),
    bookTitle: String(bookTitle),
    genre: String(genre || 'Roman'),
    serviceType: String(serviceType || 'Publication & Édition complète'),
    format: String(format || 'Physique & Numérique'),
    email: String(email || ''),
    phone: String(phone),
    summary: String(summary || ''),
    contractsAccepted: true,
    acceptedDate: nowStamped.dateFormatted,
    acceptedTime: nowStamped.timeFormatted,
    status: 'Reçu par l’équipe éditoriale HIMARA',
  };

  runtimeStore.authorSubmissions.unshift(submission);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    submission.email || MOTHER_ADMIN_EMAIL,
    `Manuscrit / Œuvre reçu : ${submission.bookTitle} (${nowStamped.dateFormatted} ${nowStamped.timeFormatted})`,
    `Référence ${submission.id} (${submission.genre}) transmise avec acceptation contractuelle.`
  );
  const socialRecord = await dispatchSocialBroadcast({
    title: `Nouvelle publication en préparation : ${submission.bookTitle} (${submission.genre})`,
    url: '/?section=auteurs',
    description: `${submission.authorName} · ${submission.serviceType}. ${submission.summary}`,
    category: submission.genre,
    baseOrigin: `${req.protocol}://${req.get('host')}`,
  });
  saveStore(runtimeStore);
  res.status(201).json({ submission, receipt, socialRecord });
});

app.post('/api/support', (req, res) => {
  const { name, email, topic, message } = req.body ?? {};
  if (!name || !message) {
    res.status(400).json({ error: 'Veuillez renseigner votre nom et votre message.' });
    return;
  }

  const ticket = {
    id: `SUP-${Math.floor(1000 + Math.random() * 9000)}`,
    createdAt: new Date().toISOString(),
    name: String(name),
    email: String(email || ''),
    topic: String(topic || 'Assistance générale'),
    message: String(message),
    status: 'Ouvert',
  };

  runtimeStore.supportTickets.unshift(ticket);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    ticket.email || MOTHER_ADMIN_EMAIL,
    `Ticket d'assistance ${ticket.id} enregistré`,
    `Objet : ${ticket.topic}. Copie transmise à ${MOTHER_ADMIN_EMAIL}.`
  );
  saveStore(runtimeStore);
  res.status(201).json({ ticket, receipt });
});

// --- WORDPRESS MIGRATION DOWNLOAD ENDPOINTS ---

app.get('/api/export/bundle.zip', async (_req, res) => {
  try {
    const zip = new JSZip();
    addDirectoryToZip(zip, path.resolve(process.cwd(), 'wordpress'), 'himara-wordpress-kit');
    const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="himara-wordpress-migration-kit.zip"');
    res.send(buffer);
  } catch {
    res.status(500).json({ error: 'Impossible de générer le kit ZIP WordPress.' });
  }
});

app.get('/api/export/theme.zip', async (_req, res) => {
  try {
    const zip = new JSZip();
    addDirectoryToZip(zip, path.resolve(process.cwd(), 'wordpress/himara-theme'), 'himara-theme');
    const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="himara-theme.zip"');
    res.send(buffer);
  } catch {
    res.status(500).json({ error: 'Impossible de générer le thème ZIP.' });
  }
});

app.get('/api/export/plugin.zip', async (_req, res) => {
  try {
    const zip = new JSZip();
    addDirectoryToZip(zip, path.resolve(process.cwd(), 'wordpress/himara-core-plugin'), 'himara-core-plugin');
    const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="himara-core-plugin.zip"');
    res.send(buffer);
  } catch {
    res.status(500).json({ error: 'Impossible de générer le plugin ZIP.' });
  }
});

app.get('/api/export/products.csv', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/import/himara-woocommerce-products.csv');
  res.download(filePath, 'himara-woocommerce-products.csv');
});

app.get('/api/export/pages.xml', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/import/himara-pages-wxr.xml');
  res.download(filePath, 'himara-pages-wxr.xml');
});

app.get('/api/export/guide.md', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/GUIDE-INSTALLATION-WORDPRESS.md');
  res.download(filePath, 'GUIDE-INSTALLATION-WORDPRESS.md');
});

app.get('/api/export/backup.json', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/backup-himara-1-ai-studio/backup-snapshot.json');
  res.download(filePath, 'himara-1-ai-studio-backup.json');
});

app.get('/api/export/wp-config.php', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/himara-cd-wp-config-sample.php');
  res.download(filePath, 'himara-cd-wp-config-sample.php');
});

app.get('/api/export/nginx.conf', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/himara-cd-nginx.conf');
  res.download(filePath, 'himara-cd-nginx.conf');
});

app.get('/api/export/deploy.sh', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/deploy-himara-wp.sh');
  res.download(filePath, 'deploy-himara-wp.sh');
});

app.get('/api/export/docker-compose.yml', (_req, res) => {
  const filePath = path.resolve(process.cwd(), 'wordpress/docker-compose.yml');
  res.download(filePath, 'docker-compose.yml');
});

// --- UNLIMITED STORAGE VAULT ENDPOINTS (NO ARTIFICIAL CAP + S3/R2 CLOUD BRIDGE) ---

app.post(
  '/api/storage/upload',
  express.raw({ type: '*/*', limit: '500mb' }),
  (req, res) => {
    try {
      const rawName = decodeURIComponent(String(req.headers['x-file-name'] || `fichier-${Date.now()}`));
      const safeName = rawName.replace(/[^a-zA-Z0-9._-]/g, '_');
      const mimeType = String(req.headers['x-file-type'] || 'application/octet-stream');
      const uploadedBy = decodeURIComponent(String(req.headers['x-uploaded-by'] || MOTHER_ADMIN_EMAIL));
      const buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.from([]);

      if (buffer.length === 0) {
        res.status(400).json({ error: 'Fichier vide ou illisible.' });
        return;
      }

      fs.mkdirSync(VAULT_DIR, { recursive: true });
      const fileId = `vault-${Date.now()}-${Math.floor(100 + Math.random() * 900)}`;
      const storedName = `${fileId}-${safeName}`;
      fs.writeFileSync(path.join(VAULT_DIR, storedName), buffer);

      const category: StoredMediaFile['category'] = mimeType.startsWith('audio/')
        ? 'audio'
        : mimeType.startsWith('video/')
        ? 'video'
        : mimeType.startsWith('image/')
        ? 'image'
        : mimeType.includes('pdf') || mimeType.includes('epub') || mimeType.includes('document') || mimeType.includes('text')
        ? 'document'
        : 'autre';

      const entry: StoredMediaFile = {
        id: fileId,
        fileName: rawName,
        storedName,
        mimeType,
        sizeBytes: buffer.length,
        category,
        storageMode: 'Coffre local HIMARA (sans plafond applicatif)',
        url: `/api/storage/files/${fileId}`,
        uploadedBy,
        createdAt: new Date().toISOString(),
      };

      runtimeStore.storedFiles.unshift(entry);
      const receipt = recordEmailNotification(
        'Accusé de réception',
        uploadedBy,
        `Fichier déposé dans le stockage HIMARA : ${entry.fileName}`,
        `Taille : ${(entry.sizeBytes / 1024).toFixed(1)} Ko · Catégorie : ${entry.category}.`
      );
      saveStore(runtimeStore);
      res.status(201).json({ file: entry, receipt });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Erreur lors de l’enregistrement dans le coffre HIMARA.',
      });
    }
  }
);

app.post('/api/storage/register-external', (req, res) => {
  const { fileName, url, mimeType, sizeBytes, category, uploadedBy } = req.body ?? {};
  if (!fileName || !url) {
    res.status(400).json({ error: 'Nom de fichier et URL cloud S3/R2 requis.' });
    return;
  }
  const entry: StoredMediaFile = {
    id: `cloud-${Date.now()}`,
    fileName: String(fileName),
    mimeType: String(mimeType || 'application/octet-stream'),
    sizeBytes: Number(sizeBytes) || 0,
    category: (category as StoredMediaFile['category']) || 'autre',
    storageMode: 'Stockage Cloud S3/R2',
    url: String(url),
    uploadedBy: String(uploadedBy || MOTHER_ADMIN_EMAIL),
    createdAt: new Date().toISOString(),
  };
  runtimeStore.storedFiles.unshift(entry);
  const receipt = recordEmailNotification(
    'Accusé de réception',
    entry.uploadedBy,
    `Média Cloud S3/R2 enregistré : ${entry.fileName}`,
    `Lien externe relié au catalogue HIMARA : ${entry.url}.`
  );
  saveStore(runtimeStore);
  res.status(201).json({ file: entry, receipt });
});

app.get('/api/storage/files/:id', (req, res) => {
  const { id } = req.params;
  const record = runtimeStore.storedFiles.find((f) => f.id === id);
  if (!record || !record.storedName) {
    res.status(404).json({ error: 'Fichier introuvable dans le coffre.' });
    return;
  }
  const fullPath = path.join(VAULT_DIR, record.storedName);
  if (!fs.existsSync(fullPath)) {
    res.status(404).json({ error: 'Contenu binaire introuvable.' });
    return;
  }
  const stat = fs.statSync(fullPath);
  const fileSize = stat.size;
  const range = req.headers.range;
  res.setHeader('Content-Type', record.mimeType);
  res.setHeader('Accept-Ranges', 'bytes');

  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;
    const chunkSize = end - start + 1;
    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${fileSize}`,
      'Content-Length': chunkSize,
      'Content-Type': record.mimeType,
    });
    fs.createReadStream(fullPath, { start, end }).pipe(res);
  } else {
    res.writeHead(200, {
      'Content-Length': fileSize,
      'Content-Type': record.mimeType,
    });
    fs.createReadStream(fullPath).pipe(res);
  }
});

app.delete('/api/storage/files/:id', (req, res) => {
  const { id } = req.params;
  const idx = runtimeStore.storedFiles.findIndex((f) => f.id === id);
  if (idx === -1) {
    res.status(404).json({ error: 'Fichier introuvable.' });
    return;
  }
  const [removed] = runtimeStore.storedFiles.splice(idx, 1);
  if (removed.storedName) {
    const fullPath = path.join(VAULT_DIR, removed.storedName);
    if (fs.existsSync(fullPath)) {
      fs.unlinkSync(fullPath);
    }
  }
  recordEmailNotification(
    'Notification de sécurité',
    MOTHER_ADMIN_EMAIL,
    `Fichier supprimé du coffre HIMARA : ${removed.fileName}`,
    `Suppression effectuée (${removed.id}).`
  );
  saveStore(runtimeStore);
  res.json({ ok: true, id });
});

// --- POLICY-COMPLIANT AUTOMATED CLIENT ASSISTANT (GEMINI 4 HYDROGEN) ---

const HIMARA_POLICY_SYSTEM_INSTRUCTION = `Tu es l'assistant officiel et courtois de HIMARA (« Bienvenue chez Himara, l'Okapi du monde », source officielle : himara.cd | www.himara.com), fondée par Fabrice MWEPU.
RÈGLES STRICTES DU RÈGLEMENT GÉNÉRAL, DU RÈGLEMENT CLIENTÈLE & DES CONTRATS DE HIMARA :
1. Respect et courtoisie absolue envers les clients, auteurs, chercheurs, artistes, cinéastes, musiciens, cordonniers, peintres, dessinateurs, artisans et vendeurs.
2. Propriété intellectuelle : toute œuvre littéraire (ex. NDOTO « RÊVE » de Fabrice Mwepu, ISBN 9786630624892, 84 pages, 31 000 CDF en promo / 38 000 CDF), œuvre artistique ou audiovisuelle (films, musique, documentaires, tableaux, dessins), création artisanale et travail scientifique (TFC, Mémoire, DEA, Thèse, Article scientifique) doit être original ou autorisé. Interdiction stricte du plagiat, des contrefaçons et du partage illégal de fichiers protégés.
3. Formulaire Partenaire (v1.1) & Commissions officielles :
   - Formule Standard 12 % (88 % reversés aux auteurs, chercheurs, artistes, cinéastes, musiciens, cordonniers, peintres, dessinateurs, artisans et producteurs).
   - Formule Premium 18 % (82 % reversés aux entreprises, électronique, import international et B2B).
   - Tout vendeur/auteur lit et accepte le Règlement Général & Contrat v1.1 (avec date et heure actualisées obligatoires) et peut télécharger sa copie PDF remplie après soumission.
4. Règlement Clientèle (v1.0) & Reçu Client horodaté :
   - Les clients peuvent créer facilement un compte client et doivent valider le Règlement Clientèle HIMARA (date et heure actualisées obligatoires) avant d'acheter.
   - Chaque commande validée délivre un Reçu Client officiel PDF (N° de reçu, Date & Heure actualisées, Vendeur, Client, Détail, Total payé, Monnaie, Référence) faisant foi pour tout retour, remboursement ou réclamation.
5. Paiements & Livraisons :
   - Paiements nationaux RDC : Paiement à la livraison (Kinshasa), Virement bancaire RDC (Equity BCDC / Rawbank), et préparation API M-Pesa, Airtel Money, Orange Money, Afrimoney.
   - Paiements internationaux : Virement SEPA/SWIFT, Ria/WU, et préparation API Visa/Mastercard, PayPal, Mobile Money Afrique & Diaspora.
   - Aucun fichier numérique payant n'est débloqué sans validation effective du paiement.
   - Livraison physique : Kinshasa (5 000 CDF), Provinces RDC (18 000 CDF), International (45 000 CDF). Numérique / E-Billet : 0 CDF.
6. Administration & Notifications : adresse mère officielle baki37124@gmail.com (support clientèle himaraa001@gmail.com), Téléphone & WhatsApp +243980101075. Chaque publication produit un accusé de réception et prépare la diffusion vers TikTok, Facebook, Instagram et LinkedIn.
7. Honnêteté : ne jamais inventer de prix, de statut de commande ou d'API déjà active si une clé/contrat marchand est requis. Réponds en français, de manière concise (3 à 6 phrases max), claire et utile.`;

app.post('/api/assistant/chat', async (req, res) => {
  const message = String(req.body?.message || '').trim();
  const history = Array.isArray(req.body?.history) ? req.body.history : [];

  if (!message) {
    res.status(400).json({ error: 'Veuillez saisir votre question.' });
    return;
  }

  const aiClient = getGeminiClient();
  if (!aiClient) {
    res.status(503).json({
      error:
        'Le moteur intelligent GEMINI_API_KEY n’est pas configuré dans Settings > Secrets. Utilisez les réponses automatiques rapides ci-dessous ou contactez +243980101075.',
    });
    return;
  }

  const contextLines = history
    .slice(-6)
    .map((m: { role?: string; text?: string }) => `${m.role === 'user' ? 'Client' : 'HIMARA'}: ${m.text || ''}`)
    .join('\n');

  const prompt = contextLines ? `${contextLines}\nClient: ${message}` : message;
  const candidateModels = ['gemini-4-hydrogen', 'gemini-4-hydrogen', 'gemini-3.1-flash-lite'] as const;
  let lastError: unknown = null;

  for (let attempt = 0; attempt < candidateModels.length; attempt++) {
    const modelName = candidateModels[attempt];
    try {
      const response = await Promise.race([
        aiClient.models.generateContent({
          model: modelName,
          contents: prompt,
          config: {
            systemInstruction: HIMARA_POLICY_SYSTEM_INSTRUCTION,
          },
        }),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error('Délai de réponse dépassé')), 18000)
        ),
      ]);

      const reply = response.text?.trim();
      if (reply) {
        res.json({ reply });
        return;
      }
      lastError = new Error('Réponse vide reçue du modèle.');
    } catch (err) {
      lastError = err;
      const errText = err instanceof Error ? err.message : String(err);
      if (errText.includes('API_KEY_INVALID') || errText.includes('PERMISSION_DENIED') || errText.includes('403')) {
        res.status(502).json({
          error:
            'Clé API Gemini invalide ou refusée. Vérifiez GEMINI_API_KEY dans Settings > Secrets ou utilisez les réponses automatiques du règlement.',
        });
        return;
      }
    }

    if (attempt < candidateModels.length - 1) {
      await new Promise((resolve) => setTimeout(resolve, 450 * (attempt + 1)));
    }
  }

  const errMessage = lastError instanceof Error ? lastError.message : 'Erreur du service assistant.';
  res.status(502).json({
    error: `Service assistant momentanément surchargé (${errMessage}). Cliquez sur « Réessayer » ou contactez WhatsApp +243980101075.`,
  });
});

// Liens courts directs (WordPress, Vendeur, Client & Contacts)
app.get(['/wp', '/wp/', '/wordpress', '/wordpress/'], (_req, res) => {
  res.redirect(302, '/?section=migration-wp');
});

app.get(['/vendeur', '/vendeur/', '/espace-vendeur', '/espace-vendeur/'], (_req, res) => {
  res.redirect(302, '/?section=vendeurs');
});

app.get(['/client', '/client/', '/espace-client', '/espace-client/'], (_req, res) => {
  res.redirect(302, '/?section=espace-client');
});

app.get(['/contact', '/contact/'], (_req, res) => {
  res.redirect(302, '/?section=contact');
});

// Retourner du JSON propre pour toute route /api/* inexistante (évite de renvoyer du HTML)
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'Point d’accès API HIMARA introuvable.' });
});

// Gestion globale des erreurs Express (JSON invalide ou exception synchrone/asynchrone)
app.use(
  (
    err: unknown,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction
  ) => {
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'Format de requête JSON invalide.' });
      return;
    }
    const msg = err instanceof Error ? err.message : 'Erreur interne du serveur HIMARA.';
    console.error('Express error:', msg);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Une erreur serveur temporaire s’est produite. Veuillez réessayer.' });
    }
  }
);

process.on('uncaughtException', (err) => {
  console.error('HIMARA uncaughtException (recovered):', err);
});

process.on('unhandledRejection', (reason) => {
  console.error('HIMARA unhandledRejection (recovered):', reason);
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    const publicDir = path.resolve(process.cwd(), 'public');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
    }
    if (fs.existsSync(publicDir)) {
      app.use(express.static(publicDir));
    }
    app.get('*', (_req, res) => {
      const distIndex = path.join(distDir, 'index.html');
      if (fs.existsSync(distIndex)) {
        res.sendFile(distIndex);
        return;
      }
      res.sendFile(path.resolve(process.cwd(), 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`HIMARA server running on http://localhost:${PORT}`);
  });
  server.keepAliveTimeout = 65000;
  server.headersTimeout = 66000;
}

startServer();
