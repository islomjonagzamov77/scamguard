# Build brief: Premyera, a cinema ticketing website

You are a senior product designer and front-end engineer. Design and build a production-quality cinema ticketing website for **Premyera**, a premiere-first cinema chain in Tashkent, Uzbekistan. The quality bar is Cinematica.uz and iTicket.uz, but the brand, layout and visuals must be original. Do not copy their logos, names, colours, copy or page layouts.

## 1. Who it's for and what they need

- **Moviegoers in Tashkent, ages 16–45, mostly on phones (about 75% of traffic).** They want to get from "what's on tonight?" to a paid seat in under 60 seconds.
- **Families** looking for kids' sessions in Uzbek or Russian dubbing.
- **Fans** chasing premiere nights and pre-sales for big releases.

The primary task is buying a ticket. Every screen should make the next step toward a seat obvious.

## 2. Brand and visual direction

- **Personality:** a cinema lobby at night. Lit posters, velvet, a paper ticket you keep. Premium, not flashy.
- **Colour tokens.** Define each colour once and support light and dark themes, following the OS setting.
  - Ground: warm black `#100A0C` (dark theme) or ivory `#F6F0E8` (light theme)
  - Primary: velvet crimson `#B8152C` (light) / `#EC3A51` (dark). Use it for primary buttons, the selected date and badges.
  - Selection: teal `#0A857A` / `#33CDBE`. Use it only for "your seats" and focus rings.
  - Held: amber `#B06D12` / `#EEAE48`. Use it only for seats other people are choosing right now.
  - Ticket paper: `#F4E9D6`, with ink `#1C1214`
- **Type**, both with Cyrillic support:
  - Unbounded 800 for display text (titles 32–66px, tracking −0.02em)
  - Onest 400–700 for body text (16px, line-height 1.55). Nothing below 13px.
- **Shape:** 12–20px radii on cards, pill buttons, 44px minimum tap targets, fine 1px borders, no heavy drop shadows.
- **Motion:** one purposeful animation, a short "pop" when a seat is selected. Respect `prefers-reduced-motion`.
- **Avoid:** purple gradients, neon-on-black, emoji icons, all-caps eyebrow labels, centring everything.

## 3. Pages and information architecture

Sticky header: logo, Movies / Events / Coming soon / Cinemas, city selector, UZ / RU / EN switch, and a My tickets icon with a count badge. On phones the nav becomes a horizontally scrolling row under the logo.

1. **Home**
   - **Top banner:** a full-width carousel of 3 featured films with snap scrolling, previous/next arrows, dots and arrow-key support. The lead slide is the next big premiere, with a live countdown (days, hours, minutes, seconds), plus a "Pre-sale tickets" button and a "Premiere night" button.
   - **What's on:**
     - A date strip for the next 7 days, labelled "Today" and "Tomorrow", with weekends in crimson. After a "Pre-sale" divider it adds the release days of upcoming premieres.
     - Filters: tabs for All / Premieres / For kids / Events, dropdowns for cinema, format and genre, and a search box.
     - Results as film cards: poster on the left; tags (premiere, #1 at the box office, format); title; genre, runtime and age rating. Below that, start times grouped by cinema. Each start time is a chip showing the time, format and language, the price, and a thin bar showing how full the hall is. The chip turns crimson with "12 left" when seats run low and shows "Sold out" when none are left. Sessions that have already started are hidden.
     - Two columns on desktop, one on phones.
   - **Special screenings:** cards with poster art, a date tile, the hall, the price and a buy button.
   - **Coming soon:** a horizontally scrolling row of posters, each with a release date and a "Remind me" toggle.
   - **Our cinemas:** address, nearest metro, phone, each hall with its seat count, and amenities.
   - **Footer.**
2. **Film page** (`/film/:slug`): a backdrop band with the poster, title, tags and a Buy button. Below it:
   - **Left:** the story plus a details list (director, cast, studio, genre, runtime, age rating, languages, formats, release date).
   - **Right:** a date strip (dates with no sessions disabled) and start-time chips grouped by cinema.
3. **Booking flow:** a full-screen overlay with 3 steps shown in a stepper.
   1. **Seats.**
      - A curved screen graphic, then the seat map with row letters on both sides and gaps for the aisles.
      - Seat types: standard; love seat (double width, priced as 1.8 seats); VIP recliner.
      - Seat states: available, sold (hatched), held by someone else (amber), yours (teal with a ring).
      - A legend showing the prices.
      - Maximum 8 seats per order. The seats are held for 10 minutes, with a visible countdown. When the hold runs out, the seats are released and a message explains why.
      - **Summary:** a sticky side panel on desktop, a sticky bottom sheet on phones.
   2. **Details.**
      - Snacks, with +/− steppers.
      - Name, and phone with a fixed +998 prefix (9 digits), validated inline.
      - Optional email.
      - Payment method: bank card, mobile wallet, or pay at the box office.
      - Promo code field.
      - The order summary shows tickets, snacks, the discount and the total, plus Back and Confirm buttons.
   3. **Ticket:** a paper-style ticket.
      - A poster strip, then film, date, time, cinema, hall, seats and total.
      - A dashed tear line with notches.
      - A QR code and booking code.
      - "Book more" and "My tickets" buttons.
4. **My tickets:** a drawer from the right listing past and upcoming tickets. Tapping one opens the full ticket.

## 4. Content and data

- **Films:** use the real current lineup, with titles, cast, director, studio, release date, runtime and age rating taken from a licensed film-data API (TMDB or similar, credited as its terms require). Use official posters and backdrops only from that API. Never hotlink images from other cinema sites.
- **Pricing (UZS):**
  - Base: 2D 45 000, 3D 55 000, XL 70 000, VIP 120 000
  - Before 12:00: 30% off
  - From 19:00: +5 000
  - Love seat: 1.8× a single seat
- **Languages:** every piece of interface text available in Uzbek (Latin), Russian and English. Dates and weekdays are localised. Money is formatted as `45 000 so'm` / `45 000 сум`.

## 5. Live behaviour

- **Seat availability updates in real time over WebSocket:** seats another customer buys turn sold within 2 seconds.
- **Seats being held by others show as amber,** live.
- **Booking must be atomic on the server.** Hold seats with a 10-minute lock, confirm at payment, and release on expiry. If two people try to book the same seat, the loser sees "Row F, seat 7 was just booked. Pick another" and stays on the seat map with their other seats kept.
- **The session list's seats-left bars update live too.**

## 6. States to design

Every list and screen needs loading (skeleton), empty ("No sessions match these filters" plus a Reset filters button), error and offline states. Also design: all sessions sold out, a session closed for sale, a seat map with only one seat left, an expired hold, a failed payment, a bad promo code, and the max-seats warning.

## 7. Accessibility (WCAG 2.1 AA)

- Contrast of at least 4.5:1 for text.
- A visible focus ring (teal, 3px).
- The full flow works with the keyboard alone, including seats.
- Every seat button has an `aria-label`, such as "Row F, seat 7, VIP, 120 000 so'm" or "sold".
- The booking overlay traps focus, and Esc closes it.
- Seat states are never shown by colour alone (sold seats are hatched).

## 8. Responsive rules

- Design for 360, 390, 768, 1024 and 1440px widths.
- Never let the page scroll sideways. Only the seat map may scroll horizontally on phones, and it opens centred.
- Content max width is 1240px, with side gutters of `max(5vw, 16px)`.
- Respect safe-area insets.

## 9. Tech stack

- Next.js (App Router) with TypeScript.
- Tailwind CSS, using the tokens above as CSS variables.
- Server-rendered pages for search engines, with Open Graph images for each film.
- PostgreSQL with these tables:
  - cinemas, halls, seat_layouts, films, sessions, seats, holds, orders, tickets
- Real-time updates over WebSockets.
- Payments through local gateways (Click, Payme, Uzum) behind one payment interface, so the UI never handles card numbers.
- An SMS code for login and for ticket delivery.

## 10. Deliverables and definition of done

1. A design system page showing tokens, type scale, buttons, chips, the date strip, film card, seat states, ticket and form fields in both themes.
2. Hi-fi screens for each page at 390px and 1440px, including the states in section 6.
3. The working build, with these passing:
   - An end-to-end test of the full booking flow on a phone and a desktop viewport.
   - A test where two browsers race for the same seat.
   - A Lighthouse run scoring Performance ≥ 90, Accessibility ≥ 95 and SEO ≥ 95 on phones.
   - A check that nothing scrolls sideways at 360px.
4. A short README covering setup, environment variables and how to seed films and sessions.

Ask before you invent anything that would be shown to real customers as fact: prices, cinema addresses, policies or film details.
