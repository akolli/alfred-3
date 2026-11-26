import { randomInt } from './cryptoUtils';

const LOWERCASE = 'abcdefghijkmnopqrstuvwxyz'; // excludes l for clarity
const UPPERCASE = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // excludes I, O for clarity
const DIGITS = '23456789'; // excludes 0, 1 for clarity
const SYMBOLS = '!@#$%^&*-_=+?';

/**
 * Curated 512-word EFF-inspired unambiguous English wordlist (9 bits per word).
 * 5 words + random digit yields ~48+ bits; 6 words yields ~57+ bits of crisp, memorable entropy.
 */
const WORDLIST: readonly string[] = [
  'acorn', 'admire', 'agate', 'alder', 'almond', 'alpine', 'amber', 'anchor',
  'anise', 'anvil', 'apricot', 'arbor', 'arch', 'ardor', 'aroma', 'arrow',
  'aspen', 'aster', 'atlas', 'atoll', 'attic', 'audio', 'aurora', 'autumn',
  'avocado', 'azure', 'badge', 'baker', 'balcony', 'ballad', 'bamboo', 'banjo',
  'banyan', 'barley', 'barrel', 'basalt', 'basil', 'basket', 'beacon', 'beaker',
  'beaver', 'beech', 'belfry', 'berry', 'beryl', 'birch', 'bison', 'bistro',
  'blade', 'bliss', 'bloom', 'bluff', 'bobcat', 'boulder', 'bounty', 'bramble',
  'brass', 'breeze', 'briar', 'bridge', 'brine', 'brook', 'brush', 'buckeye',
  'budget', 'buffalo', 'bundle', 'burrow', 'butter', 'cabin', 'cactus', 'cadence',
  'cairn', 'calico', 'camber', 'camel', 'cameo', 'canary', 'candle', 'canopy',
  'canyon', 'caper', 'caravan', 'carbon', 'cardinal', 'caribou', 'carol', 'carpet',
  'carrot', 'carve', 'cascade', 'cashew', 'castle', 'catalyst', 'cavern', 'cedar',
  'celery', 'cellar', 'ceramic', 'chalet', 'chalk', 'chamber', 'channel', 'chapel',
  'charter', 'chasm', 'cherry', 'chestnut', 'chime', 'chisel', 'chorus', 'cider',
  'cilantro', 'cinder', 'cinema', 'cipher', 'citadel', 'citron', 'citrus', 'civic',
  'clarinet', 'clarity', 'clasp', 'clay', 'cliff', 'climate', 'clover', 'cluster',
  'coastal', 'cobalt', 'cobble', 'cocoa', 'coconut', 'codex', 'coffee', 'collar',
  'comet', 'compass', 'concord', 'condor', 'conifer', 'copper', 'coral', 'cordial',
  'cornet', 'corridor', 'cosmos', 'cottage', 'cotton', 'cougar', 'council', 'courtyard',
  'cove', 'craft', 'crane', 'crater', 'creek', 'crest', 'cricket', 'crimson',
  'crisp', 'crocus', 'crown', 'cruiser', 'crystal', 'culvert', 'cupola', 'curio',
  'current', 'curtain', 'cushion', 'cypress', 'daffodil', 'dagger', 'dahlia', 'dairy',
  'damask', 'dandelion', 'dappled', 'dawn', 'daybreak', 'decibel', 'delta', 'denim',
  'depot', 'desert', 'dewdrop', 'dial', 'diamond', 'diorama', 'diploma', 'dolphin',
  'domino', 'dorado', 'dormer', 'dove', 'dragon', 'draper', 'drift', 'drizzle',
  'drumlin', 'dune', 'dusk', 'dynamo', 'eagle', 'earl', 'earth', 'easel',
  'ebony', 'echo', 'eclipse', 'eddy', 'edifice', 'egret', 'elder', 'element',
  'elm', 'ember', 'emerald', 'empire', 'enamel', 'encore', 'engine', 'enigma',
  'ensign', 'epoch', 'equinox', 'ermine', 'estuary', 'etching', 'ether', 'eucalyptus',
  'evening', 'evergreen', 'fable', 'fabric', 'facet', 'falcon', 'fallow', 'fathom',
  'feather', 'fennel', 'fern', 'ferry', 'fescue', 'festival', 'fiber', 'fiddle',
  'field', 'figment', 'filbert', 'filigree', 'finch', 'fjord', 'flannel', 'flask',
  'flax', 'fleece', 'flicker', 'flint', 'flora', 'floret', 'flute', 'foal',
  'focus', 'foliage', 'folio', 'fondue', 'forage', 'forest', 'forge', 'formula',
  'fortress', 'fossil', 'fountain', 'foxglove', 'fresco', 'frigate', 'frond', 'frost',
  'furlong', 'furrow', 'gables', 'galaxy', 'galleon', 'gallery', 'galley', 'gambit',
  'garden', 'garland', 'garnet', 'garrison', 'gazelle', 'gazebo', 'gecko', 'gemstone',
  'gentian', 'geode', 'geyser', 'ginger', 'ginkgo', 'glacier', 'glade', 'glider',
  'glimmer', 'globe', 'gondola', 'gopher', 'gorge', 'gossamer', 'granary', 'granite',
  'gravel', 'griddle', 'griffin', 'grotto', 'grove', 'gull', 'gypsum', 'habitat',
  'halcyon', 'halyard', 'hamlet', 'hammock', 'harbor', 'harmony', 'harness', 'harp',
  'harvest', 'haven', 'hawthorn', 'hazel', 'heather', 'hedgerow', 'heirloom', 'helix',
  'hemlock', 'herald', 'herbal', 'heron', 'hickory', 'highland', 'hilltop', 'hollow',
  'homestead', 'honey', 'horizon', 'hornet', 'hound', 'hummingbird', 'husk', 'hyacinth',
  'ibex', 'icicle', 'igloo', 'indigo', 'ingot', 'inlet', 'iris', 'ironwood',
  'island', 'isthmus', 'ivory', 'jacaranda', 'jackal', 'jade', 'jaguar', 'jasmine',
  'jasper', 'javelin', 'jaybird', 'jester', 'jetty', 'jigsaw', 'jockey', 'jonquil',
  'journal', 'journey', 'jubilant', 'juniper', 'kale', 'kayak', 'keel', 'kelp',
  'kennel', 'kernel', 'kestrel', 'kettle', 'keystone', 'kiln', 'kimono', 'kindling',
  'kingfisher', 'kiosk', 'kitchen', 'kite', 'knapsack', 'knoll', 'koala', 'lagoon',
  'lamp', 'lancet', 'landfall', 'lantern', 'lapel', 'larch', 'larder', 'larkspur',
  'lasso', 'lattice', 'laurel', 'lavender', 'ledger', 'legume', 'lemon', 'lemur',
  'lentil', 'leopard', 'levant', 'lever', 'library', 'lichen', 'lilac', 'limestone',
  'linden', 'linen', 'linnet', 'lintel', 'llama', 'loam', 'lobster', 'locket',
  'locust', 'lodge', 'loft', 'logbook', 'longbow', 'loom', 'lotus', 'louver',
  'lucerne', 'lumber', 'lunar', 'lupine', 'lute', 'lynx', 'lyre', 'macaw',
  'mackerel', 'madder', 'madrigal', 'magnet', 'magnolia', 'magpie', 'mahogany', 'malachite',
  'mallard', 'mandolin', 'mango', 'manor', 'mantel', 'maple', 'marble', 'marigold',
  'marina', 'mariner', 'marjoram', 'market', 'marlin', 'marmot', 'marquee', 'marsh',
  'marten', 'masonry', 'mast', 'meadow', 'medallion', 'melody', 'melon', 'memoir',
  'meridian', 'merino', 'merlin', 'mesa', 'meteor', 'mica', 'millpond', 'mimosa',
  'minaret', 'mineral', 'minnow', 'mint', 'mirage', 'mistletoe', 'mitten', 'mocha',
  'monarch', 'monolith', 'monsoon', 'mooring', 'moraine', 'morning', 'mosaic', 'moss',
  'motel', 'muffin', 'mulberry', 'mural', 'muscat', 'museum', 'mustard', 'myrtle',
  'nautilus', 'nebula', 'nectar', 'needle', 'nettle', 'newt', 'nickel', 'nimbus',
  'nomad', 'noodle', 'north', 'notebook', 'novella', 'nutmeg', 'oakland', 'oasis',
  'oatmeal', 'obelisk', 'obsidian', 'ocelot', 'ochre', 'octave', 'odyssey', 'olive',
  'omega', 'onyx', 'opal', 'opera', 'oracle', 'orange', 'orchard', 'orchid',
  'oregano', 'origami', 'oriole', 'orion', 'osprey', 'otter', 'outpost', 'overlook',
];

export interface RandomPasswordOptions {
  length?: number;
  includeSymbols?: boolean;
}

export interface PassphraseOptions {
  wordCount?: number;
  separator?: string;
  capitalize?: boolean;
  includeNumber?: boolean;
}

function shuffleArray<T>(items: T[]): T[] {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

function pickChar(alphabet: string): string {
  return alphabet[randomInt(alphabet.length)];
}

/**
 * Generates a CSPRNG high-entropy random password.
 * Guarantees at least one character from every active character class.
 */
export function generateRandomPassword(options: RandomPasswordOptions = {}): string {
  const length = Math.min(64, Math.max(12, options.length ?? 20));
  const includeSymbols = options.includeSymbols ?? true;

  const classes = includeSymbols
    ? [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS]
    : [LOWERCASE, UPPERCASE, DIGITS];
  const fullPool = classes.join('');

  const chars: string[] = classes.map((alphabet) => pickChar(alphabet));
  while (chars.length < length) {
    chars.push(pickChar(fullPool));
  }

  return shuffleArray(chars).join('');
}

/**
 * Generates a memorable Diceware-style passphrase using CSPRNG rejection sampling.
 */
export function generatePassphrase(options: PassphraseOptions = {}): string {
  const wordCount = Math.min(8, Math.max(4, options.wordCount ?? 5));
  const separator = options.separator ?? '-';
  const capitalize = options.capitalize ?? true;
  const includeNumber = options.includeNumber ?? true;

  const picked: string[] = [];
  const used = new Set<string>();
  while (picked.length < wordCount) {
    const word = WORDLIST[randomInt(WORDLIST.length)];
    if (!used.has(word)) {
      used.add(word);
      picked.push(capitalize ? word.charAt(0).toUpperCase() + word.slice(1) : word);
    }
  }

  if (includeNumber) {
    const idx = randomInt(picked.length);
    const num = 10 + randomInt(90); // 10..99
    picked[idx] = `${picked[idx]}${num}`;
  }

  return picked.join(separator);
}

export const WORDLIST_SIZE = WORDLIST.length;
