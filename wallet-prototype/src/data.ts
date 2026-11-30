// Mock content only. No network calls, no real keys.
export const community = {
  name: 'Maple Street Farm',
  cardType: 'Member',
  holder: 'Lena Ortiz',
  granter: 'Jo Alvarez',
  granterTitle: 'Volunteer lead',
  slotsLeft: 12,
  slots: 40,
  expires: 'Dec 31',
  sites: [
    { name: 'Volunteer shifts', note: 'Sign up for a shift' },
    { name: 'Claim food from the farm', note: 'This week’s share' },
    { name: 'Tool library', note: 'Borrow a tool' },
    { name: 'Workday calendar', note: 'See what’s planned' },
    { name: 'Seed swap', note: 'Trade seeds' },
  ],
  links: [{ name: 'Farm group chat', note: 'Opens WhatsApp' }, { name: 'Farm website', note: 'Opens in browser' }],
};

export const jo = {
  name: 'Jo Alvarez',
  cardType: 'Volunteer lead',
  since: 'March 2026',
  givenBy: 'Sam Rivera',
  givenByTitle: 'Farm coordinator',
  canDo: 'Can give Member cards for Maple Street Farm',
};

export const history = [
  { date: 'Dec 10', title: 'Note added by Jo Alvarez', detail: 'Finished the safety orientation.' },
  { date: 'Dec 4', title: 'Endorsed by Sam Rivera', detail: '“Thanks for helping with the harvest!”' },
  { date: 'Nov 30', title: 'Card given to you', detail: 'From Jo Alvarez’s invite link.' },
];

export const otherCard = { community: 'Maple Street Farm', type: 'Harvest crew' };
export const secondCommunity = { community: 'Eastside Tenants Union', type: 'Member' };

// A site asking for a card login (card login flow).
export const site = {
  name: 'Volunteer shifts',
  owner: 'Maple Street Farm',
  domain: 'shifts.maplestreetfarm.org',
  shares: ['That you hold a Maple Street Farm card'],
  asksForName: true,
};
export const redirect = 'shifts.maplestreetfarm.org';

// My cards. The first is on top; the rest are stacked below.
export const myCards = [
  { community: 'Maple Street Farm', type: 'Member', holder: 'Lena Ortiz', granter: 'From Jo Alvarez' },
  { community: 'Maple Street Farm', type: 'Harvest crew', holder: 'Lena Ortiz', granter: 'From Sam Rivera' },
  { community: 'Eastside Tenants Union', type: 'Member', holder: 'Lena Ortiz', granter: 'From Marcus Lee' },
];

export type Msg = { id: string; from: string; title: string; community: string; text: string; when: string; announcement?: boolean; unread?: boolean };
export const announcements: Msg[] = [
  { id: 'a1', from: 'Sam Rivera', title: 'Farm coordinator', community: 'Maple Street Farm', text: 'Harvest festival this Saturday from noon! Bring a dish to share and a friend who’s curious about the farm.', when: '9:14', announcement: true, unread: true },
  { id: 'a2', from: 'Eastside board', title: 'Card granter', community: 'Eastside Tenants Union', text: 'The building meeting moved to Thursday at 7pm in the community room.', when: 'Yesterday', announcement: true },
];
export const clusters: { community: string; type: string; messages: Msg[] }[] = [
  { community: 'Maple Street Farm', type: 'Member', messages: [
    { id: 'm1', from: 'Jo Alvarez', title: 'Volunteer lead', community: 'Maple Street Farm', text: 'Welcome! Your first shift is Saturday at 9. Wear boots, we’ll be in the east beds.', when: '8:02', unread: true },
    { id: 'm2', from: 'Priya Shah', title: 'Member', community: 'Maple Street Farm', text: 'Want to share a ride to the farm on Saturday? I’m coming from 40th St.', when: 'Mon' },
  ] },
  { community: 'Eastside Tenants Union', type: 'Member', messages: [
    { id: 'm3', from: 'Marcus Lee', title: 'Member', community: 'Eastside Tenants Union', text: 'Did you get the notice from the landlord about the boiler?', when: 'Sun' },
  ] },
];
export const unknownCount = 2;

// Names Lena has chosen, kept in Settings. Each card uses one of them.
export const myNames = [
  { name: 'Lena Ortiz', usedAt: ['Maple Street Farm', 'Eastside Tenants Union'] },
  { name: 'Lena O.', usedAt: [] as string[] },
];

// Messages from verified cards you share no community with.
// `path` is how the card is verified, from the top (a verified web address or a community) down to the sender.
export const unknownMessages = [
  { id: 'u1', org: 'Metro Daily News', title: 'Staff journalist', name: 'Dana Whitfield', path: ['metrodailynews.com/newsroom', 'Staff journalist'], when: 'Tue',
    text: 'Hi Lena, I’m reporting a story on community farms in the East Bay and would love to talk with Maple Street Farm volunteers. Would you be open to a short call?' },
  { id: 'u2', org: 'Bayview Food Co-op', title: 'Member', name: 'R. Okafor', path: ['Bayview Food Co-op', 'Member'], when: 'Nov 20',
    text: 'Hi! I saw you at the seed swap. Is your tool library open to people from other co-ops?' },
];
