# Rago CRM – Heaven Automation
Node + Express + Postgres, installable as a phone app (PWA).

## Deploy
1. Push this folder to a GitHub repo.
2. Render → New → Blueprint → pick the repo (render.yaml creates the web service + Postgres).
3. Render asks for **ADMIN_PASSWORD** when you create the Blueprint — type a strong password. Sign in as **admin** with that password. (If ADMIN_PASSWORD is left empty, the first password is Admin123 and the app keeps asking you to change it.)

## Roles
- **Super Admin** – everything, and the only person who can delete anything (tickets, customers, leads, types, brands, members, to-dos, leave requests, old data). Adds brands (Heaven, G Media, …).
- **Admin staff** – works for one brand. Super Admin ticks what they can access. Services/jobs they create go to their brand automatically, and they only see their brand.
- **Sales staff** – menus/actions ticked by the Super Admin (optionally kept to one brand).
- **Technician staff** – shared by all brands; sees only jobs assigned to them. Once one brand allocates a technician, other brands can't assign them until that open job is done.

On first start after upgrading, the original `admin` login becomes Super Admin; any other old admins become Heaven admin staff.

## Attendance
- **Check in / check out only at the office**: Heaven Automation, Thillai Nagar, Trichy (10.8225698, 78.683858), within 150 m. Super Admin can change the location, distance and "late after" time in Profile → Office location.
- Outside the office or GPS off → the person sends an **Attendance request** (date, check-in and/or check-out time, reason). Super Admin / Admin staff get a bell + phone notification and a pop-up, approve it, and the time is marked.
- Admins can also type check-in / check-out times for anyone on any past day (Attendance → Team report → person → tap the date).
- Leave (dates) and Permission (Morning / Evening) are approved the same way.
- Dashboard (Super Admin & Admin staff): today's in-office count, who is on leave, who has permission, who hasn't checked in, and requests waiting for approval.
- All times and dates are India time (IST).
Calendar colours: Present green, Absent red, Leave purple, Morning permission blue, Evening permission orange, Half day amber, Week off grey, red dot = late in, dashed = waiting for approval.

New team member (name, email, phone, role) → username + password are generated and shown once (copy or send on WhatsApp).
Local run: `DATABASE_URL=postgres://... npm install && npm start` (first login: admin / Admin123 — change it in Profile).

## Job flow
1. Admin creates ticket (optional Google Maps link) and assigns a technician → technician gets a notification (🔔).
2. Technician opens **My Jobs → To do**, taps Start work → admin is notified with time + name. If the customer has no map location, the technician's current GPS is saved and shown on a map for future jobs.
3. Pending (reason required, optional cash received) can be resumed later.
   Before **Work done** the technician must pick **Free service** or **Paid service**. Paid → **Cash** (enter amount) or **Bank** (enter amount + upload the transfer screenshot). Done → status **Awaiting Payment**.
   Call and WhatsApp buttons show on every open job (and are logged in the job history).
4. Admin taps **Payment received & complete work** → a sheet shows the cash handed over and/or the bank screenshot, admin picks the account, confirms → job becomes Resolved. Free services are confirmed the same way with nothing to record.

## Leads
When a lead's stage is **Site Visit** the form and detail screen show a location pin: paste a Google Maps link or tap **Pin my current location**; the lead detail shows the map and an **Open in Maps** button.

Notifications are in-app (checked every 20s); phone alerts show while the app is open/installed and notifications are allowed.

## Calendar, Siri & Google Assistant
Profile → "Google Calendar · Siri & Google Assistant" → Set up.
- **Google Calendar:** "Add to Google Calendar" subscribes to your personal calendar link (reminders, lead follow-ups, technicians' open jobs). Google refreshes it every few hours; each reminder also has an instant "📅 Add to Google Calendar" button.
- **Siri:** make a Shortcut (Dictate Text → Get Contents of URL with your personal link + dictated text → Speak Text) named "Rago reminder". Say "Hey Siri, Rago reminder… tomorrow 10 am call Kumar".
- **Android / Google Assistant:** long-press the app icon → "Say a reminder", or To-do → 🗣 Say a reminder.


## Team chat (Version 9)
- **Chat** menu for everyone (including support staff). **All Staff** group has every active user automatically.
- Start a **1-to-1 chat** or a **group** (＋ New). The group creator or the Super Admin can rename, add or remove people.
- Type **@** to tag a person (or **@everyone**). Tagged people get a bell notification and a phone alert.
- Send **photos** (📎, shrunk on the phone before upload) and **voice messages** (tap the mic, then send).
- Reply, copy, or delete your own messages (long-press on a phone, right-click or ⋯ on a computer). The Super Admin can delete any message or chat.
- Unread counts show on the Chat icon. Direct messages show ✓✓ Seen. You can mute any chat.

## Holidays, festivals & the daily greeting
- **Holidays** page: Tamil Nadu government holidays for 2026 and 2027, plus festivals and special days. The Super Admin can add, edit or delete days.
- Office holidays show as **Holiday** in attendance, so no one is marked absent.
- Everyone gets a wish at 8 am on the day, and a reminder after 5 pm the day before an office holiday.
- The first time each person opens the app each day, they see a short greeting: the festival wish, work anniversary, holiday notice, a thought for the day, and their tasks for the day.

## Lead discussion
- Every lead has a **Discussion** inside its pop-up for the Super Admin (MD) and the staff who created the lead or are assigned to it. You can send messages, voice messages and photos there.
- Each message alerts the others on the lead. Tapping the alert opens the lead at the discussion. Lead discussions also appear in **Chat**.
- Voice notes recorded in the New lead form, and earlier voice notes on a lead, appear in that lead's discussion.

## Projects (Version 10)
- **Projects** menu (all except support staff). Open a lead and tap **📁 Convert to project**. The lead's details and its discussion move into the project. The Super Admin can also start a blank project.
- Each project has:
  - **Chat** with messages, @tags, voice messages, photos and **files** (PDF, Word, Excel and so on, up to 10 MB).
  - **Details**: customer, call, WhatsApp, map, value, dates and the original lead data.
  - **Tasks**: a checklist with an assigned person and a due date.
  - **Files**: every photo and document shared in the chat.
  - **Team**.
- Only the **Super Admin** adds or removes people (admin staff, technicians, anyone). Everyone in the team is notified about new messages, tasks and status changes.
- Status: Planning → In Progress → On Hold → Completed / Cancelled. The Super Admin and admin staff can change it.
- Files can now be sent in every chat, not only in projects.

## Brand for technicians and support staff
- When adding or editing a team member, technicians and support staff now have a **Brand** (their home brand, used for salary and lists). Any brand can still allocate a technician.

## Titles and company names
- New lead and New service both have a **title** (Mr. / Ms. / Mrs. / Miss / Dr. / M/s.) next to the name. New forms start with **Mr.**
- New service has a **Company name** for new customers. For an existing customer, the company can be added or changed when you create the ticket.
- The company shows on ticket cards, on the ticket, and on the Customers list. Customers can be searched by company.
- When a lead is won, its company is kept on the customer.

## Services created by the MD
- When the Super Admin (MD) creates a service or job, that brand's admin staff get a notification. The ticket shows a **👔 From MD** badge and "Created by".
- When the MD allocates a technician or helper, the brand's admin staff are notified too.
- The brand choice in New service starts on **Heaven**. The note under it says that brand's admin staff will handle the ticket.

## Shift, week off, pay rules and overtime (Version 11)
- **Team → Add / Edit member** (Super Admin only) has *Attendance & pay rules* for each person. Each part has an on/off switch:
  - **Shift timing**: check-in time, check-out time and grace minutes. Late = after check-in + grace.
  - **Weekly off**: any day, Sunday by default. No check-in is needed and the person is never absent on that day.
  - **Leave & absent salary cut**: leave and absent days share the free days (default 1 a month). After that, 1 day's salary per day (loss of pay).
  - **Permission salary cut**: free permissions (default 2). Each extra one = half a day's salary.
  - **Overtime pay**: ₹ per hour. Time after the check-out time counts once it passes the set minutes. Working on the week off or a holiday counts in full. Overtime is shown in attendance and added to the salary.
- **Week off change**: staff can ask "this week I'll take Wednesday off" (Attendance → Change this week, or 🔄 Week off in Apply leave). Once admin approves, that day is off and that week's usual off day becomes a working day.
- **Disabling a member** (Status → Disabled) signs them out everywhere. They can't log in until they're set Active again, and the login page says the account is disabled.

## Notes (Version 12)
- **To-do → New note** opens an Apple Notes style editor:
  - The first line is a big bold title, and the note saves itself as you type.
  - 📌 pins a note, and the trash icon deletes it.
  - The checklist button adds ☐ boxes. Tap a box to tick it ☑, and Enter starts the next box.
- Each note has a **day** (📅 chip). It shows in that day's To-do, and the date strip shows a yellow dot.
- **All notes ›** opens the Notes list, with search, a Pinned group and notes grouped by day.
- The **Super Admin** can write a note for any staff member (👤 chip). They get a notification and the note shows on their chosen day, marked "From …". The Super Admin's Notes list can show *Notes I wrote for staff*, *Everyone's notes* or one person's notes.

## Version 13
- **Feature switches per person** (Team → Add / Edit member): team attendance (who came, leave, absent), approve leave & mark attendance, payroll, billing, edit customers, lead sources & interests, team chat, projects, sending voice messages / tasks to others. Existing Admin staff keep what they had.
- **Profile photo** can be added while creating a member. All profile pictures are round.
- **New service**: person name and company are optional; only the phone is needed.
- **Edit customer** (name, title, company, phone, email, address) from the ticket or the Customers list.
- **Customer history**: tap a customer to see tickets, payments received (with discounts), money outstanding, money still with the technician, and leads with the same phone.
- **Billing**: the technician can finish a job as **🧾 Billing**. It leaves their list and appears in the **Billing** tab for staff with the billing switch. Write the quotation (lines + notes), save it, print it, **Convert to bill**, then **Payment received** (Cash / UPI / Bank). The ticket is then Resolved.
- **Discount** on every payment confirmation: No / Yes. With Yes, enter the actual amount and the discount, and the final amount is calculated. It is saved on the customer's history.
- **Services month filter** starts on this month. Open tickets from earlier months stay visible. Pick any earlier month or All months.
- **Allocation**: technicians on leave, on their week off, on a holiday or on permission right now show as ⛔ and can't be picked. A permission later in the day is shown next to the name.
- **Lead sources & interests** can be edited (Leads → ⚙ Sources).
- **Won lead → New job**.
- **Give leave / permission** (Holidays page, Super Admin): a full-day leave or a time permission for everyone or chosen people. It's not counted in anyone's leave or permissions, and nobody is marked late or absent for it.
- **Voice messages & tasks** can be sent between admin staff (with the switch). The Super Admin sees who sent what to whom.

## Version 14 — WhatsApp (Sales & Service numbers)
A shared WhatsApp inbox inside the CRM, using Meta's official WhatsApp Cloud API.
- **WhatsApp menu**: a 💼 Sales tab and a 🛠 Service tab, each with its own unread count. Chats look like WhatsApp: green bubbles, photos, PDFs, voice notes, locations, replies to a message, and ✓ / ✓✓ / blue ✓✓ ticks.
- **Everyone with the WhatsApp switch** (Team → member → Features) can see and reply. The customer only sees your business number. Each reply shows which staff member sent it.
- **New number on the Sales number** becomes a new chat and a **New Enquiry lead** (source WhatsApp). This can be turned off in setup. A known number is linked to its lead or customer automatically.
- **New number on the Service number** becomes a new chat linked to the customer with that phone. ⋯ → *New service ticket* or *Make a lead* creates one from the chat.
- **Inside a lead pop-up** there is a WhatsApp chat on the Sales number. **Inside a ticket pop-up** there is one on the Service number.
- **24-hour rule (Meta)**: you can reply freely for 24 hours after the customer's last message (the chat header shows the time left). After that, or for a first message, send an approved **template** (📋 button). Its blanks are pre-filled with the name and shown in a preview.
- **Notifications**: a push notification for every incoming message, a bell notification for every new WhatsApp lead, and badges on the menu.
- **Voice notes** recorded in the app are converted to WhatsApp's format automatically (ffmpeg is included).
- **📊 This month**: messages sent, free replies left, and an estimated Meta bill with GST.
- Not supported yet: templates with a photo or video header.

### Meta setup (one time, Super Admin)
1. At business.facebook.com, complete **Business verification**.
2. At developers.facebook.com/apps, create an app of type **Business** and add the **WhatsApp** product.
3. Go to WhatsApp → API Setup → **Add phone number** and add the Sales number and the Service number. Copy each **Phone number ID** and the **WhatsApp Business Account ID**.
4. Go to Business settings → System users → add an Admin user. Assign the app and the WhatsApp account to it. Generate a token with `whatsapp_business_messaging` and `whatsapp_business_management` and expiry **Never**.
5. Go to App settings → Basic and copy the **App secret**.
6. In the CRM: Profile → 🟢 WhatsApp numbers → **Set up**. Paste the token, the app secret, the WABA ID and both Phone number IDs, then press **Save** and **Test connection**.
7. In Meta: WhatsApp → Configuration → Webhook. Paste the **Callback URL** (`https://YOUR-APP.onrender.com/webhook/whatsapp`) and the **Verify token** shown in the CRM setup, verify, then subscribe to **messages**.
8. In WhatsApp Manager, add a payment method and create message templates.

Instead of step 6 you can put the keys in Render → Environment: `WA_TOKEN`, `WA_APP_SECRET`, `WA_VERIFY_TOKEN`, `WA_WABA_ID`, `WA_SALES_PHONE_ID`, `WA_SERVICE_PHONE_ID`. Environment values override what is set in the app.

## Version 15 — Billing (Swipe-style)
A full GST billing section inside the CRM: **Billing** in the menu. It needs the *Billing* switch; purchases, vendors, expenses and profit need the *Purchases* switch.
- **Documents**: Quotation, Tax Invoice, Proforma invoice, Delivery challan, Credit note and Purchase.
  - A quotation can become an invoice, proforma or challan. Proforma and challan can become an invoice.
  - Duplicate, edit or cancel any document. Cancelling gives the stock back and undoes balances.
- **GST is worked out automatically**:
  - Same state as the brand: CGST + SGST. Other state: IGST.
  - Per-line discount, rates with or without GST, other charges, discount on the total, and round off.
  - HSN/SAC on every line, a tax-rate table and the amount in words on the print.
- **Each brand has its own GST profile** (Billing → Settings, Super Admin only):
  - legal name, GSTIN, state, address, logo, colour, bank, IFSC and UPI
  - default GST, default terms and print design (Modern, Classic or Thermal 3-inch)
  - numbering prefix and next number, so you can **continue from Swipe's numbers**
- **Payments**:
  - Received or partial payments (Cash, UPI, Bank, Cheque or Card) with Unpaid / Partial / Paid / Overdue status.
  - A credit note made against an invoice lowers what is due on it.
- **Share & print**:
  - Print / Save as PDF.
  - Share a link with the customer (no login needed). It shows the bill and a **Pay by UPI** button for the amount due.
  - Send the link by WhatsApp app, CRM WhatsApp or email.
- **Products & stock**:
  - Products and services with code, HSN, unit, selling and purchase price, GST, category, and opening stock with a low-stock alert.
  - Invoices and challans take stock out; purchases and credit notes put it back. Stock in, stock out and set stock, with a history for each product.
- **Customers & vendors**:
  - GSTIN (the state is filled in from it), billing and shipping address, and opening balance.
  - Each has a ledger with a running balance, and dues can be sent as WhatsApp reminders.
- **Expenses** by category.
- **Reports** (any date range, download to Excel or print):
  - sales register, GST summary (sales and purchases, B2B/B2C), HSN summary
  - item-wise sales with profit, customer-wise sales, payments, stock value
  - purchase register, expenses, Profit & Loss
- **Import from Swipe / Excel / CSV**:
  - In Swipe, export Products, Customers or Vendors to Excel and upload the file in Billing.
  - Columns are matched automatically and you can change any match before importing.
  - Existing items are updated, not duplicated (matched by code or name, and by phone or GSTIN for parties).
  - Import templates and Excel exports are included.
- **Linked to the CRM**:
  - Lead pop-up → *New quotation*.
  - Ticket billing → *Make GST invoice from these lines*. It is marked paid automatically when the ticket's payment is received.
  - The customer history shows bills and dues.
- Not included: e-invoice (IRN) and e-way bill generation, which need a GST Suvidha Provider account.

## Version 16–17 — Not assigned tickets, Warranty & Service, photo rotate
- **Not assigned**: a red tab in Service Flow, plus a dashboard tile. It lists every open ticket that has no engineer yet.
- **Warranty & Service** (new menu, plus a *Warranty & service* switch per staff member; on for Admin staff by default):
  1. **Engineer at the site** taps **Pending** and then chooses **⏸ Work pending** (same as before) or **🛡 Warranty / service material received**.
     - For material received, at least **one photo is required**. A voice message, note, item and serial number are optional.
     - The engineer's job is finished (it goes to *Awaiting Payment* as free). It is not a pending job.
  2. **The office is notified** and the case appears under **Warranty & Service** with the engineer's photos, voice message and note.
  3. **The office decides:**
     - **Type:** Warranty or Service.
     - **On site:** pick the service engineer taking care of it (they get notified), and track the work: Not started / Started / Done.
     - **Off site:** choose a **W&S vendor** (or create one on the spot), docket / RMA number, material *With vendor* → *Returned to us*, and **vendor charges**.
     - **Customer:** Free or Paid with the charge amount. Record money received (Cash / Bank + account).
  4. **Finish:**
     - **Convert to service visit** creates a new ticket for the same customer to return / install the item, with any amount still due.
     - **Close**, or **Cancel**: give a reason and say where the material is now (returned to customer / returned to vendor / left with vendor / with us).
  - **W&S vendors** are separate from purchase vendors. Each has an account: items with them now, total charges, payments (Cash / Bank) and balance to pay.
  - Every step is in the case history and also on the original ticket's timeline.
- **🏦 Bank & cash accounts** (Profile, Super Admin): edit the accounts shown when money is received or paid.
- **Photo viewer**: ⟲ / ⟳ Rotate. *Save photo* saves the rotated version.

## Version 18 — Shipping address, scrolling menu, logo fix
- **Shipping address** for every customer:
  - Fields: contact name, phone, address, city, pincode, state. It is set in Billing → Customers, or right on a bill, using the **Same as billing address** switch.
  - Every quotation, invoice, proforma, challan and credit note prints **Bill to** (billing address) and **Ship to** (shipping address) side by side.
  - When goods ship to another state, the place of supply follows the shipping state and GST changes to IGST automatically.
  - Swipe / Excel import and export include the shipping columns.
- **Desktop left menu scrolls** when there are more items than fit on the screen.
- **Billing → Settings logo** now saves correctly and prints on bills.

## Version 19 — GSTIN auto-fill, box headers, photo viewer
- **Billing Desk and Warranty & Service headers** now use the same box tiles as Services and Leads, each with a live count.
  - Billing tiles: Invoices, Quotations, Proforma, Challans, Credit notes, Purchases, Expenses, Products, Customers and Vendors.
  - Warranty & Service tiles: Open, New, In progress, With vendor, Ready, Converted, Closed, Cancelled, All cases and W&S vendors.
  - On a phone, the tiles scroll sideways.
- **GSTIN everywhere:** billing customers, billing vendors, W&S vendors, the customer edit screen and the party on any bill.
  - **Auto-fill:** type a 15-character GSTIN and the details fill in by themselves (or tap 🔍 Fetch): company (legal name), name (trade name), address, city, pincode and state. On a bill the GST type updates too (IGST for another state).
  - **Checks first:** a GSTIN with a wrong check digit is caught before any lookup, so no credit is wasted.
  - **Without a lookup key:** only the state and PAN are filled from the GSTIN.
  - **With a key:** add one in Billing → Settings → 🔍 GSTIN auto-fill (get it at gstinapi.in/api-keys), or set the `GSTIN_API_KEY` env var. The key is shown masked.
  - **Caching:** each GSTIN result is kept for 30 days, so repeat lookups are free.
- **Ticket photos (report book, work photos)** now open inside the app with ⟲ / ⟳ Rotate and Save, instead of a new browser tab.
- Env (optional): `GSTIN_API_KEY`, `GSTIN_API_URL` (default `https://www.gstinapi.in`).

## Version 20 — Free service engineers
- **Services → "Free engineers" tile**, right next to *Not assigned*. It shows how many service engineers have no job right now.
- Tap the tile to see every engineer, in four groups: **Free now**, **Busy**, **Away today** and **All engineers**.
  - **Free** means no job in *Assigned*, *On-Process* or *Pending*.
  - **Busy** engineers show each open job: ticket no, status and customer. Tap a job to open it.
  - **Away** means leave, a week off, a holiday or permission time.
  - Each engineer shows today's attendance (checked in / checked out / not checked in) and when they finished their last job.
- **Assign** on an engineer lists all *Not assigned* tickets; tap one to give it to that engineer. The free and not-assigned counts update straight away.
- Technicians don't see this list. Office staff need the create, assign or edit services permission.

## Version 21 — Brand-wise WhatsApp numbers and templates
- **Any number of WhatsApp numbers**, each with a **brand** and a **use** (Sales or Service). For example: Heaven Sales, Heaven Service, G Media Sales, G Media Service, Rago Infotech Sales and Rago Infotech Service.
  - Add them in Profile → WhatsApp setup → **📱 Numbers → ＋ Add number**.
  - Your existing Sales and Service numbers carry over with all their chats.
- **Switch on / off** each number. A switched-off number is hidden from staff and can't send. Messages that arrive on it are still saved.
- **Brand access:**
  - Staff of a brand see only that brand's numbers and chats. A number set to *All brands* is shared.
  - Super Admin sees every number.
  - Push alerts go only to people who can see the number.
- **Inbox:** one tab per number plus *All chats*, with an unread count on each. In *All chats*, every chat shows which number it is on.
- **＋ Chat** starts a chat with any mobile number from the number you pick.
- **Which number is used:** from a lead, ticket or bill, the app picks the brand's Sales number (for leads) or Service number (for tickets). When more than one number could fit, it asks **"Send from which WhatsApp number?"**
- **Sales numbers:** unknown numbers that message a Sales number become a lead of that number's brand. You can turn this off per number.
- **Different company accounts:** a number can have its own WhatsApp Business Account ID and its own token, for a company in another Meta business portfolio.
  - **Test connection** checks every number and every account.
  - It switches each account's messages to the CRM on.
- **Templates (to message a customer more than 24 hours after their last message):**
  - **📋 Templates** lists every template with Meta's review status (approved, pending, rejected with the reason).
  - **➕ New template** offers ready-made texts for each brand: greeting, enquiry follow-up, quotation sent, reconnect, service update, engineer visit, service done and payment reminder. Review and send them to Meta for approval from inside the CRM.
  - Templates are named after the brand (`heaven_…`, `gmedia_…`, `rago_…`). Staff see only their own brand's templates and shared ones.
- Monthly usage is shown per number.

## Version 22 — Billing: brand choice, Bill of Supply, drafts, seal & signature, bank accounts
- **Choose the brand at the top of the Billing Desk** (All brands · Heaven · G Media · …). Invoices, quotations, customers, expenses, the overview, the counts and the reports then show only that brand. The app remembers your choice. New bills are made for the chosen brand. Products and vendors are shared by all brands.
- **Bill type on every bill: Regular (GST) or Bill of Supply.** A Bill of Supply adds no GST, hides the GST columns and prints with the title "Bill of Supply".
- **Purchase price with GST or without GST:** set this on each product. When the product is used on a purchase, its rate follows that setting.
- **Categories right inside the quotation / invoice:**
  - Tap a category to see its products and add them with one tap.
  - Tap **＋ Add category** to make a new one on the spot. You can also make one from the product form.
  - Items are tagged with their category, and the printed bill groups the items under category headings.
- **GST 18% by default.** The items header has a **GST** box with **Apply to all**, which sets the same GST on every item. It also has a **Rates: Without GST / With GST** switch for all items.
- **＋ Add description** under an item now opens only a description box. HSN and unit still come from the product.
- **Several bank accounts per brand** (Billing → Settings → Bank accounts; the first one is the default). While creating a quotation or invoice, choose which account to print, or choose "Don't show bank details".
- **Round seal and signature:** upload them in Billing → Settings. The white paper background is removed automatically. They print above "Authorised signatory" on quotations and invoices. You can switch them off on any bill.
- **Drafts:** closing a quotation or invoice you are creating asks you to **Save**, **Save as draft**, **Discard** or **Keep editing**. This happens with ✕, the Esc key or a tap outside. There is also a **📝 Save as draft** button.
  - A draft has no number yet. It does not touch stock, totals or balances.
  - Find drafts under the **📝 Drafts** filter. Open one with **Continue editing**. Saving it for real gives it the next number. A draft can also be deleted.
- **Full view:** opening a quotation or invoice now shows the complete bill, exactly as it prints, with logo, items, GST table, bank, seal and signature. **☰ Summary** shows the short view. The printed / shared bill also fits better on phones.

## Version 23 — Billing works like Swipe: table lists, row menus, full-page create, Convert at the top
- **Lists as a table** for invoices, quotations, proforma invoices, challans, credit notes and purchases. Columns: Amount · Status · Bill # (with who made it) · Customer (with phone and a WhatsApp dot) · Date (with "an hour ago" / "Yesterday, 3:05 PM").
  - **Status tabs with counts:** All · Open · Closed · Lost · Cancelled · Drafts. Invoices and purchases have All · Unpaid · Partial · Paid · Overdue · Cancelled · Drafts.
  - A **period** box: This year (April to March) · This month · Last month · Last year · All time. There is also a search box and a **＋ Create** button.
  - **Footer:** Total and Closed (for invoices: Received and Due), and pages of 50 with ‹ 1 / N ›.
  - On phones every bill shows as a card.
- **Buttons on each row:** ₹ (record a payment on an unpaid invoice), 👁 View, ➤ Send, and **•••**. The ••• menu has:
  - Edit, Download PDF / Print, Thermal print, Duplicate, Send / share and Payment received
  - Mark accepted / Mark lost, Credit note
  - **Convert to** Invoice / Proforma invoice / Delivery challan
  - Cancel
  - Drafts have Continue editing and Delete draft instead.
- **Create / edit opens as a full page** with a back arrow, the number box (prefix + automatic number) and Save at the top.
  - Type (Regular · GST or Bill of Supply) and brand.
  - A Select-customer panel and a Date / Validity / Reference panel.
  - **Products & Services:** search a product, type the **Qty**, tap **＋ Add to Bill**. Or type any name and press Enter to add a one-time line. "⊕ Add new product" is right there, along with the category chips.
  - Item table: Product name · Qty · **Unit price** · **Price with GST** (type either one and the other fills itself) · **Discount in % or ₹** (tap the % / ₹ button) · GST · Total.
  - **Apply discount (%) to all items**, the GST Apply to all box, and an Items / Qty count.
  - **Bottom bar:** Save as draft · Save and print · Save.
- **Quotation view has its actions at the top:** Edit · Download PDF / Print · Send · ₹ Payment received · **Convert ▾** (to Invoice, Proforma invoice, Delivery challan) · ••• More (Thermal print, Duplicate, Mark accepted / lost, Credit note, Cancel). A proforma invoice can now also become a delivery challan.
- **📊 Insights** (new Billing tile). It greets you ("Hi, name 👋") and shows any period: last 30 days, this month, last month, last 3 months, this year, last year or custom dates. Every number is compared with the period just before it.
  - **Business overview:** a bar chart of Sales / Purchases / Expenses per day (per week or month for long periods), with the previous period in grey and an average line. Hover a bar to see its values; a Table view is also there. Next to it: Sales +, Purchases −, Expenses − and **Net**.
  - **Receivables** and **Payables:** amount outstanding, overdue count, number of customers / vendors and the oldest bill. Aging breakdown: 0–5, 6–10, 11–20 and 20+ days.
  - **Cash flow:** money in, money out (vendor payments + expenses) and net, with ↗ / ↘ %. Inflow **by mode** or **by bank**.
  - **Expenses** with the top expense categories.
  - **Customers:** active, repeat and with dues, plus top customers by revenue. **Vendors:** active and with dues, plus top vendors by spend.
  - **Products:** units sold and top selling products. **Top categories** by revenue, units or orders. **Inventory health:** out of stock, low stock, healthy.
  - Follows the brand chosen at the top.
- **📦 Inventory** (new Billing tile):
  - Four boxes: **Low stock** (items and qty), **Positive stock**, **Stock value at sale price** and **Stock value at purchase price**. Tap a box to filter.
  - Search, category and status filters.
  - Table: Item · Qty · Status (In stock / Low / Out) · Purchase price (incl. / excl. tax) · Sale price · Last updated · **Stock in / Stock out** buttons on every row.
  - **⬇ Bulk stock in / ⬆ Bulk stock out:** pick many items, type each quantity and add a note, then save once.
  - **🕘 Timeline:** every stock move (sales, purchases, returns, manual and bulk) with the bill number, who did it and the note.

## Version 24 — Field Visits (sales staff check in / out at sites, photos, customers, GPS route and km)
- New menu item **📍 Field Visits** for anyone with the new permission **"Field visits"**. Sales staff get it automatically; switch it on for others in Team. A second permission, **"See everyone's field visits, routes & kilometres"**, is for managers. Super Admin and Admins have both.
- **▶ Start day:** tap it when leaving home or the office. Kilometres are counted from there.
- **📍 Check in here:**
  - The phone's GPS location is saved, with its accuracy shown.
  - **Old customer:** search by name, company or phone. It shows ✅ *Old customer* with their details, service tickets and **earlier visits** (date, who went, result and notes).
  - **New customer:** name, company / shop, phone and address. If the phone number already belongs to a customer, the app offers to use that customer.
  - **Purpose:** Sales visit · Product demo · Follow-up · Site survey · Payment collection · Service / support · Other.
  - **Photos** straight from the camera, plus an optional note.
- **While on site:** a card shows the customer, the check-in time and how long you have been there. Add more photos (up to 20) and write the **description**; it saves by itself.
- **✓ Check out:**
  - The description is required, and so is **how it went**: Interested · Quotation needed · Order confirmed · Follow-up later · Not interested · Payment collected · Other.
  - Next follow-up date (optional). The check-out GPS location is saved.
  - A **new customer is saved to Customers**, and also **added as a lead** (source "Field visit", assigned to the sales person, with the site location and the visit note) unless you switch that off.
- Then travel to the next place and check in / check out again. **🏁 End day** when finished. You can still check in later if needed.
- **Route & kilometres:**
  - While the day is on and the app is open, the phone's GPS position is recorded every 30 seconds or more.
  - Poor GPS fixes and impossible jumps are ignored.
  - The km between each place is the distance along the recorded route.
  - If the app was closed while travelling (iPhone and Android don't let web apps track in the background), it uses the straight-line distance + 25% and marks it **"approx."**. Keep the app open while travelling for exact km.
- **Day view:**
  - Tiles: Visits · Km travelled · Time on site · New customers.
  - A **map** of the route with numbered stops (start point in green) and **Open route in Google Maps**.
  - A timeline of every stop: check-in / check-out times, time spent, km from the previous place, purpose, result, follow-up, phone, address, description, photos (tap to enlarge), check-in and check-out places on Google Maps, and links to the lead and customer.
  - Pick any date to see past days.
- **Team** (managers): every person on the road that day, with visits, km, time on site, first check-in, last check-out and where they are now ("At Murugan Traders" / "Travelling" / "Day ended"). Tap a person to see their day, map and photos.
- **Month report:** km and visits per day for any person and month. Tap a day to open it.
- The map library is now inside the app (`public/vendor/leaflet`), so maps don't depend on another website. Map tiles come from OpenStreetMap.

## Version 25 — Real Google Maps road km, ₹/km travel allowance, product move up / down, expense categories
- **Kilometres now come from Google Maps road distance** (Google Routes API):
  - Each leg is measured by road: start of day → first visit, visit → next visit, last visit → end of day.
  - **This works even when the app was closed while travelling**, because Google gives the road distance between the check-out point and the next check-in point.
  - When the app was open, the GPS points are sent to Google as "via" points, so detours are counted too.
  - Each leg shows "12.4 km by road (Google Maps · ~25 min)". Results are stored, so Google is asked only once per leg.
  - Without a key (or if Google fails), it falls back to the GPS route / straight-line estimate as before. Super Admin sees Google's error message and a **↻ Recalculate km with Google** button.
- **Super Admin → Field Visits → ⚙ Km & rate:**
  - Google Maps API key (stored safely, shown only as ••••1234) with a **🧪 Test Google key** button.
  - Vehicle: Two-wheeler or Car (Google measures the road route for that vehicle).
  - **Rate per km (₹)** for everyone, plus an optional **different rate per person**.
- **Travel allowance = km × rate**, shown on the day view (tile "Travel allowance ₹… @ ₹x/km"), in the Team view (per person and total) and in the Month report (per day and total). When a person taps **End day**, that day's rate is fixed, so later rate changes don't alter past days.
- **Quotation / invoice items can be re-ordered:** **▲ / ▼** buttons under each item (big on phones), and on a computer you can drag the **⋮⋮** handle. Items save and print in that order.
- **Expense categories:** **＋ New category** in the expense form and **＋ Add category** in the Expenses list. New categories appear with the standard ones, and "Other" stays last.
- **New role "Sales admin"** (made by Super Admin or an Admin with Team access). It manages the sales team:
  - sees **all leads of their brand** (new feature "See all leads of the brand")
  - sees **everyone's field visits** with routes, km and allowance
  - billing and team attendance
- **🎭 Roles & features** (Super Admin, Team page):
  - **Add your own roles** (e.g. "Marketing Executive"). Each one "works like" Admin, Sales admin, Sales, Technician or Support staff and has its own feature switches.
  - **Change the standard features** of each built-in role, or **Reset to standard**.
  - Optional: **give the new features to people who already have that role**.
  - When adding a member, the new roles appear in the Role list with their features ticked automatically. You can still switch any feature on / off for that one person.
  - Removing a role keeps the people's features; their label goes back to the base role.
  - Support staff can now also be given Field visits.
- **Desktop sidebar:** shows icons only. **Move the mouse over it and it opens with the names** (over the page, so nothing jumps). It closes when the mouse leaves.
- **Smoother on phones:** faster taps (no tap delay or grey flash), a small press effect on buttons, and pages / pop-ups don't drag the whole app when scrolled to the end.

## Version 26 — ₹/km per person on the user form, field visits assigned from leads, map fix
- **Per-person kilometre rate while creating / editing a member (Super Admin):** when **Field visits** is ticked, a box **"📍 Field visit rate per km (₹)"** appears. Each marketing / field person can have a different rate. Empty = the common rate in ⚙ Km & rate. It is the same rate as in ⚙ Km & rate, so changing it in one place changes it in the other. Only Super Admin sees and sets it.
- **Assign a field visit from a lead (Super Admin, Admin, Sales admin):**
  - In the lead pop-up there is a new section **📍 Field visits** with a **📍 Assign field visit** button. Choose the field sales person (only people with Field visits are listed, with how many visits they already have), the date (today / tomorrow / any later day) and a note.
  - The person gets a **notification** (bell + phone push). Tapping it opens Field Visits.
  - The lead now **shows in that person's Leads** (even if it is not assigned to them), with a badge **"📍 Visit · name · date"** on the lead card ("Visited" once done). Admin and Super Admin see the same badge.
  - On their **Field Visits** page a **🗓 Planned visits** list comes first: today, overdue and coming visits, with the customer, phone, address, the note, who assigned it, **🧭 Go** (Google Maps directions) and **📍 Check in**.
  - Checking in from a planned visit fills the customer from the lead. At check-out no duplicate lead is made; the customer is linked to the lead.
  - The visit result goes into the **lead history**, the planned visit becomes **Visited**, and **the person who assigned it gets a "✅ Field visit done" notification**.
  - The assigner can **cancel** a planned visit (✕ in the lead), and the field person is told.
- **Fix:** the map on Field Visits no longer covers the bottom menu bar and the top bar while scrolling on phones.

## Version 27 — Field Sales Dashboard for Super Admin / Admin / Sales admin
- **Super Admin no longer gets Start day / Check in / GPS tracking.** Field Visits opens the **📊 Field Sales Dashboard** instead. Admin and Sales admin (anyone with "See everyone's field visits") get the same dashboard; if they also do field visits themselves they keep **My day**.
- **Tabs:** Dashboard · Person (any field person's day: map, photos, notes, km) · Team today · Month report.
- **Period:** Today · This week · This month · Last month.
- **Tiles:**
  - Field staff out today (e.g. 7/17) and **on site now**
  - Visits, **Km travelled**, **Travel allowance ₹**
  - New customers, **Orders confirmed**, **Planned visits** (with how many are late)
- **🟢 Live today:** a map with each person's last position. The badge colour shows On site, Travelling or Day ended. Each person shows their status ("At Murugan Traders since 10:20", "Travelling", "Day ended", "Not started") and today's visits and km. Tap a person to see their day.
- **How visits went:** results of all visits (Order confirmed, Quotation needed, Interested…) with bars and %.
- **👥 By person:** visits, km, allowance, rate, new customers, orders, planned and late visits per person. Tap a person to see their month.
- **🗓 Planned visits** (assigned from leads) with late ones in red, and **🕘 Latest visits** with photo, customer, person and result.
- Admin / Sales admin of a brand see only that brand's field staff.

## Version 28 — Field visit questions at check-out, stronger protection

**Field Visits — questions only at check-out**
- Check in is now one tap: only the time and GPS location are saved.
- Everything else is asked when the person taps **Check out**: customer (search old or add new), purpose, photos, description, how it went, next follow-up, and "add as lead".
- Check-out will not finish until a customer is chosen or typed.
- Visits planned from Leads still know the customer at check-in, so check-out skips the customer step for them.

**Protection**
- Security headers on every page (stops other sites from framing the CRM, blocks unknown scripts, hides the server type).
- The app page sent to browsers is compacted: comments removed, inner names shortened. The readable code stays only on GitHub and the server.
- Server files (server.js, package.json, .env, node_modules) can never be downloaded. Search engines are told not to index the CRM.
- Database and internal errors are no longer shown to users. They only show "Something went wrong" (details go to the Render log).
- An account locks for 15 minutes after 10 wrong passwords, even when the attempts come from different networks. This adds to the existing limit per network.
- Every API checks login and permissions on the server, so a user gets only the data and features their role allows, even if they try to call the API directly.

**What protection cannot do (honest note)**
Any web app has to send its screen code to the browser to run it, so a determined person can still read the compacted code. The real protection is what stays on the server: passwords, API keys, the database and the permission checks. To keep it safe:
1. Keep the GitHub repo **private**.
2. Never share the Render dashboard or the environment keys.
3. Give each user only the features they need (Settings → Roles / user form).
4. Turn off a user as soon as they leave.

## Version 29 — Call leads, email from your own mailbox, delivery details, bill filters, branch-wise products

**Billing**
- Every list (invoices, quotations, challans…) can be sorted by tapping **Amount, Status, Bill #, Customer or Date**. Tap again to reverse the order.
- **⚲ Filter**: amount from/to, status, bill number, customer, date from/to, and delivery (not delivered yet / transport / collected).
- **Create Quotation / Invoice**: the category chips are gone. Product search shows only the chosen branch's products (plus products shared by all branches).
- The customer box now also shows the **open leads of that branch**. Picking a lead links the bill to the lead, and it becomes a customer when you save.
- **Products & Inventory are branch-wise.** Each product has a Branch (or "All branches"). Use **🏷 Set branch** on the Products tab to move many products at once, e.g. "all products not given a branch yet → Heaven".

**Delivery (invoices and delivery challans)**
- Choose **🤝 Collected by customer** (who collected it, date) or **🚚 By transport** (transport name, tracking / LR number, vehicle number, date, details, photo).
- Set it while creating the bill or later with the 🚚 Delivery button. It is printed on the bill.

**Call leads (Android phones)**
- New menu **Call leads**. Calls of the set length (default **5 min**) from the chosen SIM come in with number, contact name, duration and SIM.
- Tap **＋ Add to leads** (source "Call") or Ignore. Calls with a number that is already a lead are added to that lead's history automatically.
- Super Admin / Admin set the minimum call length and choose incoming/outgoing (⚙ Call length).
- Turn on **"Call leads"** on the user (Team → user → features). It is on by default for new Sales and Sales Admin users.
- This needs the small **Rago Calls** Android app (sign in once, choose SIM, allow call logs). iPhone does not allow any app to read calls.

**Rago Calls Android app**
- The app file is inside the CRM: `public/app/rago-calls.apk`. Staff download it from **Call leads → Download app** (Android only).
- Install: allow "Install unknown apps" for the browser when Android asks. Open the app, check the CRM address (`https://rago-crm.onrender.com`), and sign in with the CRM username/password.
- Choose the SIM, then tap **Allow permissions** (Call logs + Phone).
- Android 13+: if Call logs is greyed out, go to App info → ⋮ → **Allow restricted settings** first.
- Set battery to **No restrictions** for Rago Calls. It syncs after every call and every 15 minutes, plus "Sync now".
- Only calls of the set length or longer are sent. Short calls never leave the phone.

**Warranty & Service — transport**
- On each case, add the transport details for every trip: **Received from customer, Sent to vendor, Back from vendor, Sent to customer**.
- Each trip is "by transport" (courier / transport name, tracking or LR number, vehicle, date, details, photo) or "by hand" (person name). Every trip is added to the case history.

**Mail**
- New menu **Mail**. Each user connects **their own Hostinger email** once (email + password). The CRM checks sending and inbox before saving. The password is stored encrypted and never shown again.
- Read your inbox and sent mail, open and reply.
- **✉ Email** buttons on quotations/invoices (adds a "View bill" button with the link) and on leads. Emails sent from the CRM are saved in the mailbox's Sent folder and in the lead's history.

**Render setup (one time)**
- Render → your service → Environment → add `MAIL_KEY` = any long random text (e.g. 40 letters and numbers). Do this before staff connect their email. Don't change it later, or everyone has to reconnect their email.

## Version 30 — Credit period per customer, overdue block with MD approval

**Credit period**
- Each customer can have their own **Credit period (days)** (Billing → Customers → edit).
- When you make an invoice for that customer, the due date is filled automatically (bill date + credit days).
- Customers without their own period use the **default credit period** from Billing → Settings → Credit control.

**Stop new bills while a bill is overdue (switch in Billing → Settings → Credit control, MD only)**
- When it is on, a new **invoice or quotation** for a customer with an overdue invoice cannot be saved. This also covers converting a quotation into an invoice.
- Overdue means the due date (plus any "extra grace days") has passed and money is still due.
- In the bill editor, a red box under the customer shows the overdue bills and the amount as soon as the customer is chosen.
- Staff can still **save as draft**. Other bill types (proforma, challan, credit note) and other customers are not affected.
- The block is lifted when:
  1. the overdue payment is received, or
  2. the **MD (Super Admin) approves**. Staff tap **🔒 Ask MD approval** (with a note), and the MD gets a notification and sees **🔒 Approvals** in Billing. An approval is valid **till tonight** for that customer.
- The MD can also approve directly while saving ("Approve as MD & save"). Every approval is recorded.

## Version 31 — Rago CRM Android app (the CRM + call leads in one app)

**What it is**
- One Android app, **Rago CRM** (`public/app/rago-calls.apk`, downloaded from `/rago-crm.apk`). It opens the CRM and stays logged in.
- It is an update of the Rago Calls app: phones that have Rago Calls get it updated without uninstalling, and it keeps the same signing key.
- Every CRM update (GitHub → Render) shows up in the app by itself. A new APK is only needed when the app itself changes.

**Works inside the app**
- Camera and gallery for all photo uploads (check-in, delivery, warranty), microphone for voice notes, and GPS for field visits.
- **Field visit km keep counting when the app is closed.** A "Field visit day is on" notification shows while the day is on, and it stops when the day ends.
- Print / Save as PDF for bills, ledgers, reports and salary slips (opens Android's print screen).
- WhatsApp, phone, maps and email links open in their own apps. Excel/CSV downloads go to the phone's Downloads folder.
- Phone back button: closes the open pop-up first; on a plain screen the app goes to the background.
- **Phone notifications:** new CRM alerts (leads, approvals, call leads…) show on the phone within about 15 minutes, even when the app is closed.
- **Call leads:** open Call leads → **This phone → Set up** → "Turn on with my CRM login" → allow Call logs → choose the SIM. No second password needed.

**Install**
1. On the Android phone, open the CRM in Chrome → Call leads → Download app (or open `https://rago-crm.onrender.com/rago-crm.apk`).
2. Open the file → Install. Allow "Install unknown apps" if asked.
3. Open Rago CRM → log in → allow Location, Camera, Microphone and Notifications when asked.
4. Battery: Settings → Apps → Rago CRM → Battery → **No restrictions**.

iPhone: keep using Safari → Share → Add to Home Screen. Call leads are not possible on iPhone.

## Version 32 — Call leads managed by Admin, staff filter, Super Admin reads mailboxes, email when Render blocks mail ports

**Call leads**
- **Staff filter** (Admin / Super Admin): choose a person to see only their calls and counts.
- **Only Admin / Super Admin set it up:**
  - Call leads → **👥 Staff phones**: choose the SIM for each person (All SIMs / SIM 1 / SIM 2). Their phone follows it at the next sync.
  - Only Admin / Super Admin can remove a phone or change the call length.
  - In the app, staff only see the SIM (read only) and cannot switch call leads off.
- Rago CRM app **v3** (included as `public/app/rago-calls.apk`) is needed for the SIM-from-CRM part. It installs over v2.

**Mail**
- **Super Admin can open any staff mailbox** (Mail → mailbox picker). This is read only: no reply, and messages are not marked read for the staff. Staff see "The Super Admin can read this mailbox" when they connect.
- Super Admin's "Sent from CRM" shows everyone's emails.
- **"Could not reach the mail server" when connecting:** Render's free plan blocks the email sending ports (465 / 587). Now:
  1. The CRM tries both ports.
  2. If sending is blocked, the email still connects. The inbox works and a clear "Sending is blocked" note shows.
  3. Super Admin can turn on **Mail → Settings → Sending route → Brevo**. Emails then go through Brevo over normal web traffic, still **from each person's own address**, with a copy in their Hostinger Sent folder.
- Brevo setup:
  - Make a Brevo account.
  - Senders, Domains & IPs → Domains → add your domain, and copy its DNS records into Hostinger → Domains → DNS until it shows verified.
  - SMTP & API → API keys → Generate → paste it in the CRM.
- Other fix: move the Render service to a paid plan (mail ports open). Then no Brevo is needed.

## Version 33 — Warranty & Service filters by branch, UI check of every screen

**Warranty & Service**
- **Branch tiles** (All branches / Heaven / G Media …) like Billing. The case counts follow the chosen branch, and the choice is remembered.
- **⚲ Filter:** type (Warranty / Service), handled (on site / off site / not decided), W&S vendor, engineer, received from/to date, transport (has details / none yet).
- **Sort:** recently updated, newest, oldest, most money due.
- Cards show the branch (when viewing all branches) and how many transport trips are recorded.

**UI fixes after checking every screen on desktop and phone**
- **Desktop side menu:** with many menus it no longer fit the screen, and Mail, Chat, WhatsApp, Projects, Warranty, Attendance, Salary and Holidays were hidden below it. Now it shows ⌃ / ⌄ arrows when there are more menus, the open screen is always scrolled into view, and the icons are a little tighter on shorter screens.
- Customers: the search box now uses the full width (it was cut to "Search name, company or ph…").
- Profile on phone: the notification sound "On" button no longer squeezes the text.
- Checked all 19 screens and the main pop-ups (lead, bill, service, warranty case, team, new invoice) at desktop and phone size: no sideways scrolling and no page errors.

## Version 34 — Delete permission, call leads phone + delete

- New feature switch **"Delete records"** (Team → user → features, or Roles). It covers leads, customers, service tickets, products, call logs and warranty cases.
  - **Super Admin can always delete.**
  - Other users can delete only when the Super Admin turns this on for them. It is off by default, also for Admin.
  - Before, product delete was open to every billing user; now it needs this switch.
- **Call leads:** 📞 button on every call (tap to call back) and 🗑 delete. The Ignored / Added / Already-leads tabs have **"Delete all"**. Deleting a call never deletes a lead made from it.
- **Warranty & Service:** 🗑 Delete on a case (with the permission).

## Version 35 — Company accounts (step 1 of selling Rago CRM)

- Rago CRM can now hold **many separate companies**. Each company has its **own private section of the database** (a Postgres schema) with its own leads, customers, bills, staff, settings, logo, WhatsApp, mail and call leads. One company can never see another's data.
- **Your current data is company #1** and nothing moved. All current logins, bill links, calendar links and phone apps keep working.
- **Usernames are unique across all companies**, so staff log in normally and land in their own company. There is no company code to type.
- Links that work without login (shared bills, calendar, Siri reminders, phone app, bill logo/seal) carry the company inside them.
- **WhatsApp for other companies:** each company gets its own webhook address, shown in its WhatsApp setup.
- Reminders, holiday greetings and other background jobs run for every company.
- New menu **Companies** (only for you, the Rago owner):
  - totals: companies, active users, paid companies;
  - every company with owner, phone, city, users, plan and status;
  - **＋ New company** (creates the company and its Super Admin login);
  - **Pause / Activate** (a paused company cannot log in).
- Next steps: modules + free plan (Attendance free up to 5 users), then signup with Razorpay.

## Version 95 — Service month, field km and call sync checks

- **Service list by month:** a ticket now shows in every month it belongs to: the month it was created, plus the month its work was finished, resolved or paid. Example: created in November, finished and paid in December → it shows in **December** too, where the money came in (and still in November, where it started). The payment itself was always saved on the day it was received, so Dashboard, Payments and Staff report already counted it in December.
- **Field visit km:** with no Google Maps key, km come from the phone's GPS points. When the phone is locked, points are far apart and the straight line between them cut the road's corners, so the map km came out lower than the odometer. Long gaps now get the usual road factor (× 1.25), like the straight-line estimate. For exact road km, add the Google Maps key in Field visits → settings.
- **Call sync:** under each phone, Call leads now shows what the last sync did: calls read, new, added to existing leads, **too short (under the set minutes, not kept)**, already in. If a phone has not synced for over a day, it shows a red warning with the fix (open the app, battery "No restrictions", Sync now).

## Version 94 — Warn when the new engineer's phone alerts are off

- Re-assigning a job (including a Work Pending job) to another engineer was checked again: the new engineer gets "New job assigned" in the 🔔 bell, the job moves to Assigned, and the old engineer gets "Service reallocated".
- The phone only rings if that engineer has turned on alerts on their phone. Now, when you assign someone whose phone alerts are OFF, the CRM tells you straight away ("📵 … has phone alerts turned OFF — please call them") with the steps to turn them on: 🔔 bell → Turn on → Allow.

## Version 93 — Full QA pass (all roles, desktop + phone)

- Tested on a test server with 10 customers, 2 Admins (one per brand), a Sales user, a Sales Admin and 5 engineers: tickets, assigning, start/photos/finish (Free, Paid, Pay later, Billing), pending, admin settle, leads, leave/permission, quotations, invoices, payments, notifications and permission blocks — 95/95 checks passed.
- Every menu opened as Super Admin, Admin, Sales Admin, Sales and Technician on desktop and phone: no script errors, no sideways scrolling.
- Fixed: Sales staff opening a ticket saw a "Not found" pop-up and the ticket chat stayed on "Loading…". They now see a short note that the ticket chat is only for the Super Admin, branch Admins and the engineers on the ticket.

## Version 92 — Choose which WhatsApp numbers each person can use

- **Team → Add / Edit member**: when **WhatsApp** is ticked, a new box **"🟢 WhatsApp numbers they can use"** lists every number of their brand (Sales, Service…). Tick only the ones this person should see and reply on — e.g. service engineers → Service number, sales staff → Sales number.
- New service engineers start with only the Service number(s) ticked; everyone else starts with all numbers.
- Existing staff keep seeing every number of their brand until you change it.
- Chats can only be assigned to people who can use that number. Super Admin always sees all numbers.

## Version 91 — WhatsApp number form: lead switch only for Sales numbers

- In **WhatsApp setup → Edit number**, the "New number → create a lead" switch now shows only for **Sales** numbers. It never did anything on Service numbers (service chats don't create leads), so it is hidden there to avoid confusion.

## Version 90 — Google review link sent with every service report

- When the service report is sent on WhatsApp (from Rago, automatically after the customer replies, or "Send from my phone instead"), the message now ends with that branch's Google review link:
  "⭐ Happy with our service? Please share your review on Google: https://g.page/r/…/review"
- The link is the one saved for that brand in **Billing → Settings → Service report → Google review link**.
- The online service report also shows the **⭐ Review us on Google** button for every customer (unless the Super Admin marked "Don't ask" on that service).

## Version 89 — Pay later: no GST or service-charge questions

- When the engineer picks **🕒 Pay later**, the app no longer asks **Regular · GST / Bill of Supply** or the **service charge** — the office fixes the amount later. Just tap Finish.
- If the engineer still wants the customer to sign a bill right now (Sign & make bill), the app asks for the bill type at that moment only.

## Version 88 — Past visit popup: long issue list no longer cut off

- In the **Past visit** popup, a long list of issues (e.g. "Camera Issue, Automation Issue, Intercom Issue, …") now wraps onto the next lines instead of running off the right edge — on computer and phone.

## Version 87 — Notification taps always open the right screen

- **Tapping a notification always opens the app** — on the phone and on the website. If the app is closed it opens; if it is open in the background it comes to the front; if it is still loading, the tap waits until it is ready instead of being lost.
- **Goes to the exact place** — a slow screen (for example the dashboard still loading) can no longer paint over the screen the notification opened. Service → the job popup, leads → the lead, chats → the chat, leave → Attendance → Requests, payroll, calls, etc.
- Fixed wrong destinations: "Material lost / missing" now opens **Issues** (it used to open Attendance); a leave cancel request opens the Super Admin's **Requests** tab; unknown links open your home screen instead of Attendance.
- New service worker (rago-v87) — phones pick it up automatically the next time the app is opened.

## Version 86 — Every permission separate, leave cancel request, delete only for Super Admin

- **Permissions one by one** — when creating a user nothing is ticked; tick only what they need (or "Tick the usual set for this role"). Bundled permissions are split:
  - Billing: Billing menu · Quotations · Tax invoices & credit notes · Proforma · Delivery challans · Record payments · Add/edit products · Edit stock · Billing reports · Purchases & vendors · Expenses · Profit & loss
  - Settings lists: Lead sources & interests · Call-ignore reasons · Product & expense categories
  - Attendance & pay: Approve requests · Mark attendance · Payroll · Give salary advances
  - Existing staff keep exactly what they could do before (given the new separate items automatically once).
- **Deleting is only for the Super Admin** — the "Delete records" permission is removed, and "Delete my account" shows only for the Super Admin.
- **Leave cancel request** — an employee can ask to cancel an approved leave / permission / week-off (with a reason). The Super Admin gets a notification, sees it under Attendance → Requests → Waiting and taps **Approve cancel** or **Keep the leave**. Pending requests can still be cancelled straight away.

## Version 85 — Complaint / feedback box on every service report

- Every service report now shows a **"📞 Complaint or feedback?"** box on the left, beside the seal, with your message and a tap-to-call number. It always shows — if no number is set, the branch phone is used.
- Edit it any time in **Billing → Settings → 🧾 Service report — complaint / feedback box** (or Settings → Service report): one message and number for all branches, or a different one per branch.
- The bottom of the report now only shows the Google review button (after the Super Admin approves the rating).

## Version 84 — Half-day leave shown to admins

- Leave requests, approvals, "Coming up" and "On leave today" now show **½ day** with **First half / Second half** (full-day leaves say "full day"), so the admin and Super Admin see exactly what was applied.

## Version 83 — Past visits: tap to see everything

- Customer history on a ticket is now a timeline. Tap any earlier visit → a pop-up with ticket times (created, assigned, started, finished, resolved), engineer / helper, customer rating, problem, work done, material used (qty), all photos (tap to zoom), voice notes, files and photos from the ticket chat, signatures, chat messages, the full timeline and the full service report.
- Seen by admins and by the engineer / helper allocated to a ticket of that customer — only through that ticket. Other engineers cannot open it.

## Version 82 — Leave "already have a request" made clear

- If a leave clashes with one you already sent, the message now shows which one (type, full or half day, when sent, reason) with **Cancel that one & send this** and **Just cancel that one** buttons.
- Sending the same request twice (double tap / slow network) no longer shows an error — it says it is already sent.

## Version 81 — Half-day leave, material Issues, new service report, customer history

- **Half-day leave** — choose Full day / First half / Second half. Counts as 0.5 leave in attendance, salary and the staff report.
- **Service report print** — bigger logo, branch seal + signature, just "BILL OF SUPPLY" / "REGULAR BILL", customer phone, ticket created / assigned / started / finished times, material with quantity only (no amounts), no "material not used" section.
- **Customer feedback at signing** — company rating 1–5 ★, engineer rating 1–5 ★ and Good / Bad; all printed on the report. The Super Admin can approve a rating for a Google review (adds a "Review us on Google" button and opens a WhatsApp message).
- **Settings → 🧾 Service report** — complaint number + message in the report footer, Google review link, and the WhatsApp number that sends reports (per branch: service or sales number).
- **Missing material → Issues** — if less material comes back than expected, it is highlighted in red and an Issue opens. The ticket can't be resolved (payment can still be saved). The engineer gives the reason: found (enter received qty + date → closes) or lost (Super Admin is notified → approve, or cut salary from the engineer / helper / staff involved this month).
- **Stock by hand** — stock in / out / set only for the Super Admin or staff given "Edit stock by hand".
- **Customer history** — Projects have a 🗂 History tab: all quotations, invoices, services and reports of the customer; tap to open; ⬇ full project report (also offered when the project is marked Completed). Engineers see earlier services of the customer with material used and the full report.
- **Invoice items** show Out of stock / Low stock / In stock while billing.
- **Dropdown lists** (lead sources, interests, call-ignore reasons, categories) are managed only in Settings by the Super Admin or staff given "Settings lists".
- **Calls** — saved contacts can be ignored without a reason; reasons list is in Settings. The Calls screen refreshes by itself.
- **Mobile** — the page no longer redraws while you scroll or touch.
- Removed "Finish without bill" (Pay later stays) and the Billing option for service engineers.
- Staff report: leave and absent counted separately; rejected payments and duplicate ticket payments no longer counted.

## Version 80 — Service report says "Regular Bill" or "Bill of Supply"

- The line under SERVICE REPORT now reads "REGULAR BILL · with GST" or "BILL OF SUPPLY · without GST" (it said "Tax Invoice" before).

## Version 79 — Branch seal on the service report, Bill of Supply start number

- The service report (in the app and the customer's link) now shows the branch's round seal and authorised signature, with "For <branch name> · Authorised signatory". It uses the seal and signature uploaded for that branch in Billing → Settings. No seal uploaded → nothing extra is shown.
- Billing → Settings → Numbering has a new "Bill of Supply — starting from" box for each type, so the BOS series can continue from your last Bill of Supply this year.

## Version 78 — Year-wise bill numbers, separate Bill of Supply series

- Numbers now carry the year: **INV-2026-001**, **QT-2026-001**, **PUR-2026-001**, PI-, DC-, CN- the same way.
- A **Bill of Supply** has its own series: **BOS-2026-001** for invoices (QT-BOS-2026-001 for quotations etc.). Regular and Bill of Supply never share numbers.
- This year's Regular series carries on from the old numbers (after INV-050 comes INV-2026-051). The "Next no." start in Billing → Settings still applies.
- Every new year starts again at 001, based on the document date. Each branch keeps its own series.
- Switching a saved document between Regular and Bill of Supply gives it a number from the other series (the editor tells you before you save).

## Version 77 — WhatsApp leads open for the person handling the chat

- Fixed: an Admin / staff member handling a WhatsApp chat got **"Not found"** when opening its lead (the lead made automatically from the chat had no agent, so only the Super Admin could see it).
- Anyone the chat is assigned to (main or extra person) can now open and work on its lead. If the chat is unassigned and its lead has no agent, people who can see the chat can open it too.
- Assigning a chat (or replying first) also gives its lead to that person when the lead has no agent yet — so it shows in their **Leads** list. Existing WhatsApp leads with no agent are given to their chat's person automatically.
- Privacy unchanged: when the chat is taken away from someone, they no longer see a lead that is not theirs.

## Version 76 — WhatsApp: see why a message did not send, make a lead from the chat

- **Message not sent? It now stays in the chat** with a red **⚠ Not sent** box showing Meta's reason in plain words (e.g. payment method missing, number not registered, account restricted, spam limit, template paused) and the Meta code, plus **↻ Try again** and **✕ Remove**. Messages that fail later (Meta reports "failed") show the same plain reason under the message.
- **🎯 Make lead** button on the chat bar (next to ＋ Label): name, company, interested in, value, priority, next follow-up, stage, agent and notes (the customer's last message is filled in). Source = WhatsApp; the chat stays linked. When the chat already has a lead the button shows **🎯 Lead · stage ›** and opens it.

## Version 75 — WhatsApp: give a chat to several people, easy "who can see" switch

- **👥 Assign a chat to one or more people.** In a chat, tap the new **Assigned to** button (avatars + name, e.g. "Ravi +2"). Tap people to tick them; the first is the **★ Main** person ("Make main" changes it). Everyone ticked sees the chat, finds it in **Mine**, and gets a 🔔 when it is given to them and when the customer writes. The chat list shows "👤 Ravi +2". Clear = unassigned.
- **👀 Who can see WhatsApp chats** (Super Admin, change any time — applies at once):
  - ⭐ Assigned chats + new unassigned ones (default)
  - 🔒 Only chats assigned to them
  - 👀 All chats — anyone can see
  Change it from the assign box (**Change**) or WhatsApp → ⚙ Setup → "Which chats do staff see?". Super Admin & Admins always see all chats.

## Version 74 — Services: work form at allocation, many job types, Bill of Supply, stock links

- **New service / job:** the 🧰 Work form is no longer on the create screen. It appears in the ticket under **Assign** (with the technician) — pick the engineer, add materials if needed, tap Update ticket.
- **Job / issue type — choose one or more** (e.g. "Camera Issue, Network / Wi-Fi Issue"), when creating and in ✎ Edit. Filters and the dashboard chart count each type.
- **Warranty & service** is no longer shown in the office / assign view. The engineer records it in the job report (Finish → "Warranty / service material received"). Cases already made still show in the ticket.
- **Report book photo is optional** for the engineer.
- **Service report bill type like invoices:** the engineer picks **🧾 Regular · GST** or **📄 Bill of Supply · no GST**. The report says "SERVICE REPORT — TAX INVOICE · with GST" or "SERVICE REPORT — BILL OF SUPPLY · without GST".
- **Stock ↔ service tickets:** material given to the engineer, returned and used now links to its ticket:
  - Billing → Inventory → 🕘 Timeline: "🧰 To engineer" / "↩ Back from engineer" with a **🔧 Ticket #** link, and a filter "Service material (tickets)".
  - Product details → **🔧 Used in service tickets**: given, used, returned and **with engineers now**, with each ticket (tap to open).
  - Older moves are linked to their ticket automatically.

## Version 73 — WhatsApp screens fit every phone and laptop

- **⚙ Setup is no longer cut off** on the WhatsApp page — ＋ Chat, 📋 Templates, 📊 and ⚙ Setup always fit in one row (laptop and phones down to 360 px wide).
- WhatsApp setup on phones: the webhook URL / verify token boxes are wider with a small Copy button; number cards put the switch, 🤖 and Edit on their own line; "Last messages from Meta" uses the full width.
- Templates page on phones: "＋ New marketing / utility template" is a full-width button under the heading.
- Bulk WhatsApp on phones: campaign totals show 2 per row so nothing is cut off.

## Version 72 — Template Manager, 8 ready-made templates, safer password

- **New page: WhatsApp Templates** (left menu, next to Bulk WhatsApp; also 📋 Templates on the WhatsApp page). Pick the number, then two sections:
  - **📣 Marketing** — 4 ready-made drafts: greeting, enquiry follow-up (buttons "Send quotation" / "Call me"), special offer ("Yes, interested"), festival wishes.
  - **🔧 Utility** — 4 ready-made drafts: service update, service report ("Reply YES to get your service report"), payment reminder, engineer visit.
  - **Your own** templates below — make as many as you like with ＋ New marketing / utility template.
  - Each card shows its status: 📝 Draft · ⏳ Pending · ✅ Approved · ❌ Rejected (with Meta's reason, "Fix & send again") · ⏸ Paused · ⛔ Disabled. ✎ Edit & send for approval opens the editor with the text and buttons filled in.
- **The extra 📣 Bulk button on the WhatsApp page is removed** — use Bulk WhatsApp in the left menu (it still only offers ✅ approved templates).
- **Free replies split:** "💬 free replies 40 / 1,000 (32 chat replies + 8 bulk text)". Bulk text sent inside the 24-hour window is a Meta service message too, so it uses the same 1,000 — now shown separately.
- **Security:** render.yaml no longer contains Admin123 — Render asks for `ADMIN_PASSWORD` when the Blueprint is created. If the Super Admin still uses Admin123, a 🔐 "Change the default password" box appears after login until it is changed. Existing deployments keep their settings and data.

## Version 71 — Meta's new pricing: 1,000 free replies per number

Meta (from 1 Oct 2026): each WhatsApp number gets **1,000 free service messages a month** (replies, photos, files, auto-replies, report links). After that each reply is paid. **Template and bulk messages are always paid.**

- **💬 Free replies** counter for each number: WhatsApp → "📊 This month: 💬 free replies 28 / 1,000 · 📋 3 paid templates · 📣 bulk".
- **Only a warning, never a stop:** at 90% and at 100% the sender sees a ⚠ message and Admin / Super Admin get one 🔔 notification each (once a month per number). Replies keep sending.
- The old "1,000 free" for templates and bulk is now called **🛑 CRM safety limit for paid messages** (change with `WA_FREE_TEMPLATES` / `WA_FREE_BULK`, 0 = no limit). The free replies number can be changed with `WA_FREE_SERVICE` if Meta changes it.
- Messages typed in the WhatsApp phone app are not counted by the CRM — **🟦 Meta usage (real)** shows Meta's own numbers.

## Version 70 — Real Meta usage, photo + button templates

- **🟦 Meta usage (real)** — WhatsApp → the "📊 This month" button (Admin / Super Admin). Read straight from Meta (WhatsApp Business Account → pricing analytics) for this month: charged and free messages by category (marketing, utility, authentication, service) for each number, and Meta's approximate cost. ↻ Refresh asks Meta again (otherwise cached 15 minutes). Meta can take a few hours to update; the invoice is in Meta Business Settings → Billing & payments. The access token needs the `whatsapp_business_management` permission.
- The CRM's own counter is now called **"CRM monthly limit"** (e.g. "templates 5 / 1,000") — not "free". Meta bills separately.
- **Templates with a photo and buttons** (WhatsApp → Templates → ➕ New template):
  - **Top of the message:** None · 🔤 Heading · 🖼 Photo (JPG / PNG up to 5 MB). The photo is uploaded to Meta for approval and kept in the CRM, so chats, the Service Report send and Bulk use it automatically (in Bulk you can still choose a different photo).
  - **Buttons (up to 3):** 💬 Quick reply (e.g. "Yes, interested"), 🔗 Website link (up to 2), 📞 Call phone (1). Button text up to 25 letters.
  - Live preview shows the photo and the buttons as on the phone.
- If Meta cannot find the app for the photo upload, set `WA_APP_ID` (Meta app ID) in Render → Environment.

## Version 69 — Service Report: one GST switch, discount approval, send on WhatsApp

- **Engineer types only the price per unit** (without GST) for each product used, and the **service charge**. No more "price includes GST?" question per product.
- **One GST switch for the whole bill:** ✅ Yes = GST on every product (its own %) and on the service charge (18%) · 🚫 No = no GST anywhere on the report.
- **Live totals while typing:** products total, service charge, GST, total, received and balance.
- **Customer paid less? Admin approves the discount.** If cash/bank received is less than the total, the engineer taps **🙏 Ask admin to approve ₹… discount** (with a reason). Admin / Super Admin get a 🔔 notification and approve (the amount can be changed) or reject in the ticket. The bill can only be made after approval; if the amounts change afterwards, approval is needed again. The report shows "Discount (approved by …)".
- **Report title "SERVICE REPORT"** (default document type; Bill of Material / Supply / Quotation still available). Shows Products total, Service charge, Taxable value / CGST / SGST (only with GST), Discount, Total, Received and Balance.
- **🟢 WhatsApp right after the bill:** the engineer sends the report from the CRM's WhatsApp number (Cloud API):
  - customer messaged in the last 24 hours → the report link goes at once;
  - first time / older chat → pick an approved template (blanks pre-filled with name and ticket no.) — **when the customer replies, the report link is sent automatically**;
  - "Send from my phone instead" and "Copy link" are always there.
- The report link (`/sr/…`) opens without login and cannot be guessed. The 🟢 WhatsApp button also shows next to the signed report in the job and ticket views.
- Tip: make a Utility template such as *"Hello {{1}}, the service for your ticket {{2}} is complete. Reply YES to get your service report."*

## Version 68 — WhatsApp & Bulk made simple, free 1,000 a month

- **Only working numbers show.** The empty "Sales" / "Service" numbers made by older versions (no Phone number ID, no chats) are removed. The WhatsApp side list, ＋ Chat and "Send from which number?" only offer numbers that are switched on and connected. Super Admin sees one small "finish setup" line if a number is missing its ID or token.
- **No ₹ amounts anywhere.** Instead: **Free every month — 1,000 template messages and 1,000 bulk messages**, with a "free left" bar on the Bulk page, in the WhatsApp side panel and in the monthly view. When the free messages are used up, sending stops with a clear message and starts again on the 1st. Change with `WA_FREE_TEMPLATES` / `WA_FREE_BULK` in Render → Environment (0 = no limit).
- **Bulk WhatsApp is one simple screen:** 1 Who gets it → 2 Message → 3 Send, live preview, "Send to 25 people" button showing how much of the free 1,000 it uses. Test send is one tap.
- **Template approval from the campaign:** templates waiting for Meta show "⏳ Waiting for Meta's approval" (with ↻ Check now) and rejected ones show Meta's reason. **＋ Make a new template** right inside the campaign — Admins can make templates too (not only Super Admin). The approval is checked automatically every few minutes; a 🔔 notification comes when Meta approves.

## Version 67 — small WhatsApp fix

- After sending the first message of the day in a chat, the date label ("Today") showed twice — fixed.

## Version 66 — WhatsApp: staff see their own chats, voice messages fixed

- **Which chats staff see** (WhatsApp → ⚙ Setup → Team inbox): **⭐ Their own chats + new unassigned ones** (new default, best for business) · Only chats assigned to them · All chats of their branch number. Super Admin and Admins always see all. Applies to the list, unread numbers, phone alerts and opening a chat by link.
- **Voice messages**: every recording (Chrome OGG/WebM, iPhone/Mac MP4) is re-made as a clean WhatsApp voice file before sending — fixes "Media upload error … application/octet-stream".

## Version 65 — WhatsApp: template approval in the CRM, phone app + CRM on one number, voice fix

- **Template approval shows in the CRM**: after "Send to Meta for approval", Meta's answer comes back — **✅ approved** or **❌ rejected with Meta's reason** — as a 🔔 notification (tap → Templates) and in **Templates → 📬 Sent for approval from the CRM**. Works by Meta's template webhook (subscribe **message_template_status_update** in Meta → WhatsApp → Configuration → Webhook fields) and, if that is off, the CRM asks Meta every few minutes while the Super Admin is online.
- **Same number in the WhatsApp Business app and the CRM** (Meta "coexistence"): replies typed on the phone show in the CRM chat as **"Phone app"** (subscribe **smb_message_echoes**), and the **old chats** Meta sends when the number is connected are imported (subscribe **history**). Repeats are ignored.
- **Voice messages from iPhone / Mac** (recorded as audio/mp4) failed with "Media upload error" — every voice note is now converted to WhatsApp's own voice format (OGG) before sending.
- Super Admin password list: an older password (saved one-way) now appears after that person logs in once.

## Version 64 — WhatsApp team inbox (like Rago Team Inbox)

Same numbers and chats as before (G Media connected; add Heaven the same way in WhatsApp → ⚙ Setup → Numbers). New in the WhatsApp page:
- **Tabs**: **New** (nobody has replied yet) · **Open** · **Mine** · **Unassigned** · **Closed**, with counts. **Label filter** next to search.
- Chat bar: **labels** (＋ Label), **Assigned to** (anyone who can use that number — they get a notification), **✓ Close chat / ↺ Reopen**. A closed chat opens again when the customer writes. The first person to reply gets the chat automatically.
- **📝 Internal note** (switch next to Reply): yellow note only the team sees; @name tags a person.
- Team lines in the chat: "Assigned to …", "Chat closed by …".
- **⚡ Quick replies**: ⚡ button or type **/** — saved answers, **{name}** = customer's first name.
- **😊 Emoji** picker (computer; phones use the keyboard).
- **🤖 Auto-replies per number** (Setup → Numbers → 🤖): **welcome** message (new customer or after 24 h quiet) and **away** message outside office days/hours (once per 6 h). Free — they answer the customer's own message.
- **📊 WhatsApp reports**: chats, messages received, replies sent, average first-reply time, not replied, open / unassigned now, per day chart, by staff, labels.
- Setup → **🏷 Labels** and **⚡ Quick replies** (Super Admin / admins). Default labels: Hot lead, Quotation sent, Paid, Complaint, Follow up.

## Version 63 — Work form prices by the engineer (with / without GST), document type, payments per branch, payment date

- **Work form**: the office adds only product, qty and details — **no price** when creating the ticket.
- **Engineer**: when a material is marked as used, it asks **Price per unit** and **"Price includes GST?" — Yes, incl. GST / No, + GST** (GST % from the product, 18% for a new one). Needed before Paid / Pay later / Sign & bill (not for Free).
- **Bill / report** follows it: incl. GST → GST is taken out of the price; + GST → GST is added. Each line shows rate without GST, GST % and ₹, amount; totals show **Taxable value, CGST, SGST, Total**.
- **Document type** when signing: **Bill of Material / Supply of Material / Quotation** — the printed title follows it.
- No text gets highlighted while signing.
- **Payments per branch**: each branch's admins see **only their own cash / bank accounts** (no other-branch accounts showing ₹0). Super Admin sets the branch of each account in **⚙ Accounts & opening balances**; an account with no branch shows only where it was used. Payment screens list the ticket branch's accounts.
- **Billing overview** cards in the same style as Payments (HDFC / Cash): dark **Sales this month** card, then Received, To collect (red), Purchases, To pay vendors, Expenses, Quotations — swipe on phones, tap to open.
- **📅 Payment date** on "Confirm payment / Payment received / Pay later" — the payment (and the completion) is saved on that date (no future dates). Payments page shows it on that day.

## Version 62 — Same mobile number at another location (like Swipe)

- **Customers** (Billing → Customers / ＋ Customer) and **Leads**: saving a number that is already saved no longer stops you. A pop-up shows who already has it (name, company, address) and asks **"Add again as a separate customer / lead at <new address>?"** → **Yes, add as new** saves it (e.g. another site or branch with the same contact). Cancel keeps the form open.

## Version 61 — Lead fixes, month-end backup, attendance GPS, menu numbers off

- **Menu numbers & "🆕 new" panel removed** (Leads, Services, Billing, Warranty, Projects, Field visits, Call leads, Attendance) and no yellow highlight. Only **WhatsApp** and **Chat** show numbers. Fixed: the Chat number was also written on the WhatsApp badge.
- **Leads**
  - Opening a lead no longer jumps down to the chat (the chat box was taking the cursor).
  - **📝 Notes & call log**: a note shows straight away under the box (newest first, who and when), with the lead's own notes on top. Enter key adds it.
  - **⏰ Reminder** in *New lead*: date **and time** → goes to the agent's to-do with a reminder (before: date only, no reminder).
  - After **Edit → Save** the lead opens again, so the follow-up card (change date / time / who) is right there.
- **💾 Backup** (Super Admin, Profile): one ZIP with an **Excel file** (a sheet per table) + an exact copy (data.json) for restoring. "With photos & files" includes photos, voice notes and files. **Every month-end** (last 3 days, and first 5 days of the next month) a pop-up + bell reminds you until the backup is downloaded.
- **Attendance check-in**: when the phone's GPS is slow indoors the app now tries again longer and uses the last good location from the past 10 minutes. If there is still no location it explains exactly why (blocked permission or weak signal) with **↻ Try again** — instead of "Location is off".

## Version 60 — Cash & bank balances, Work form with signed bill, Pay later, notification fixes

**Payments (🏦 Accounts & timeline)**
- Cards on top: **Total available funds** and the **closing balance of every cash / bank account** (opening + money in − money out). Tap a card to see only that account.
- One timeline of every payment in and out — service tickets, invoices, purchases, expenses, Warranty & Service, money in / out and transfers — with mode, linked ticket / bill, party, date & time, account and who entered it. Search, Today / This week / This month / Last month / This year / Custom, Received / Paid out, CSV export.
- Footer: **Net balance · You received · You gave** (transfers between accounts are not counted).
- **＋ Money in**, **− Money out**, **⇄ Transfer** (e.g. petty cash deposited in the bank), **⚙ Opening balances** (Super Admin).
- Older payments saved without an account show **Set account**. Expenses now ask **From account**. Office-bill payments in cash now ask which cash account.
- **⏳ Amount pending from customers** — pay-later tickets and unpaid office bills; tap to open.
- The old daily screen is still there as **🔧 Service collections**.

**Work form (materials) on service tickets**
- New service → **🧰 Work form**: search the product list or add a new product (optionally saved to the product list), with qty, rate and details. Also **＋ Add materials** later inside the ticket. Stock goes down when material is given.
- Engineer (Mark pending / Work done): marks **how much was used** of each item (− / ＋). **＋ Need extra material / bought on site** → admin gets a notification and adds it (link to a product, rate, "bought on site" keeps stock right) → it appears in the engineer's list.
- **✍ Sign & generate bill**: engineer signature + customer signature → **work bill** with company, customer details, date & time, materials used, service charge, total, payment (Free / Paid / Pay later), unused material and both signatures. Print / Save PDF.
- Unused material shows as **📦 Material not submitted to admin** — on the engineer's My Jobs, at the top of the ticket and on the Services page. Admin taps **✓ Material received** (checks the qty) → back into stock (anything missing counts as used).

**Pay later**
- Engineer can finish with **🕒 Pay later** (and an optional service charge). The job leaves the engineer; the office sees it under Amount pending. When the customer pays, the office enters the amount, mode and account → ticket closes. Or **close as free**.

**Notification fixes**
- Phone alerts now open the exact place (lead, warranty case, project, note, ticket chat…). Before, many opened only the CRM home.
- Tapping an alert while the app is open but asleep now reloads straight to that place if the app does not answer.
- Profile / Companies alerts no longer open Attendance. Ticket-chat alerts open the ticket at its chat.
- Chat alerts on phones wait for the chat list before opening the conversation (before: sometimes an empty screen).
- The "🆕 new items" panel no longer covers pop-up buttons.

## Version 59 — New items highlighted until opened, ticket chat above WhatsApp

- Menu numbers (Leads, Services, Billing, Warranty & Service, Projects) no longer disappear just by opening the screen. Each new item is **highlighted in yellow with a red NEW tag** in the list, and the number **goes down by one** each time you open one of them.
- The "🆕 N new" panel lists the unopened items; **✓ Mark all as seen** clears them all at once.
- Service ticket: **💬 Ticket chat comes first**, then WhatsApp.

## Version 58 — Ticket chat inside the ticket, separate project button, phone fixes

- Services: **💬 Ticket chat** now opens right inside the ticket (like the Leads chat) — no separate button. Works for office staff and engineers.
- **📁 Make a project from this ticket** is now its own button at the bottom, next to Edit / Delete.
- Phones: the **?** help button hides while you type or are in a chat, so tapping Send no longer opens help.
- Staff report on phones: compact filter, totals in 2 columns, detail tables scroll sideways instead of being cut off.

## Version 57 — Product prices with and without GST

- Product box (Billing → product): **Selling price** and **Purchase price** each show the amount **with GST** (big), **without GST** + the GST amount, and how the price was saved ("Saved as with GST / without GST"). New **Margin** tile (selling − purchase, without GST, and % on cost).
- Inventory list: purchase and sale price show both amounts with paise (e.g. ₹118.00 with GST · ₹100.00 without).
- Product form: a live line under the price — "Customer pays ₹… with GST · ₹… without GST · GST 18% = ₹…" — that changes as you type or switch "Selling price includes GST".

## Version 56 — See which items are new

- When you tap a menu item that shows a red number (Leads, Services, Billing, Warranty & Service, Projects, Field visits, Call leads, Attendance), a **"🆕 N new in …"** panel lists exactly those items — name, details, who added it and when — since you last looked. Tap one to open it (it gets marked as seen); ✕ closes the panel.

## Version 55 — Engineers by branch, ticket group chat, fix for new installs

- **Service engineers follow the branch** chosen at the top: the assign list in tickets and the engineers board show only that branch's engineers (engineers with their home branch / "Salary paid by" set to it, or with no branch who work on its jobs).
- **🎁 Special leave & permission given** (Attendance and Holidays → button): every leave / permission the company gave — reason, date, time, given by, and the list of people who got it. Super Admin can cancel it for one person or for all (they get a notification). The team leave list by branch no longer hides staff without a branch.
- **💬 Ticket chat** on every service ticket — a group chat like the lead chat with the Super Admin, that branch's Admins and the engineer / helper on the ticket (and who created it). Messages, voice and photos. When the engineer changes, the chat members change too. Ticket chats also appear in Team chat (🔧) and follow the branch.

- Fix: Version 54 could not start on a brand-new (empty) database — e.g. a new company signing up in the sale version — because a Call leads column was added before its table existed. Fixed and checked on an empty database. Existing CRMs were not affected.

## Version 54 — Champions, birthdays, call approvals & report, lead follow-ups, Super Admin name

- **🏆 Champions pop-up for everyone** (once a day, first open): yesterday's best — 💎 Platinum (1st), 🥇 Gold (2nd), 🥈 Silver (3rd) — for leads closed (won), money collected, sales (invoices), services done (engineers), leads added, quotations, calls, lead follow-ups, site visits and attendance (early birds / days present). Tabs for **This month** and **Last month**; on the 1st it shows last month's champions. "Congratulations" line when you are in it. Button **🏆 Champions** on the To-do page. Super Admin is not ranked.
- **Birthdays**: Date of birth on the user form (Team). On the day everyone sees "🎂 Today is …'s birthday" (To-do page all day + greeting pop-up) with **💬 Wish** (opens a chat); the person gets "Happy birthday"; notifications at 8 AM.
- **Call leads**: **Ignore** needs a reason → staff ignores wait for the **Super Admin to approve** (notification; ✓ Approve / ↩ Send back). New tab "Ignore — waiting approval". **No delete** for calls any more. **📊 Report**: totals (calls, talk time, added to leads, already leads, ignored, not done) + per-day chart + each person, **Details** per person with every call, Print.
- **Staff report**: 🏆 **Highest leads converted** (top 3 with value), awards (best conversion %, most calls, collections, services, warranty, invoices), new **Converted** and **Warranty** columns.
- **Leads — next follow-up** in the lead view (not in Edit): **Me / Someone else**, date and time, note → goes to that person's to-do with a reminder + notification; they can open the lead.
- **Super Admin name** can be edited (Profile → ✎ Edit; also from Team).
- Fix: database updates now reach every company in the sale version (some new columns were not being added for other companies).

## Version 53 — Usernames & passwords for the Super Admin

- **Team → 🔑 Usernames & passwords** (Super Admin only): everyone's username and password, search, tap to show, copy one login (with the CRM link) or copy all.
- Passwords are kept as a locked copy (AES-256) the moment they are created, reset or changed by the person — readable only by the Super Admin.
- Passwords from before this version were saved one-way and can never be read back: they show **"Not known"** with a **Reset** button that gives a new password you can see and share.
- Tip: in Render keep **SESSION_SECRET** (or set **PW_VAULT_KEY**) unchanged — it is the key for the locked copies.

## Version 52 — Exact bill amounts, "new" numbers, safe pop-ups, projects from tickets / visits, PF · ESI · PT · TDS

- **Billing (quotations, invoices, all bills)**: amounts keep paise (e.g. ₹1,456.78). **Round off is now OFF by default** for every brand; tick "Round off total" on a bill (or in Billing settings) when you want it — the round-off line shows below the total only then.
- **"New" numbers on the menu** (Super Admin / Admin), like WhatsApp's unread count: Leads, Services, Billing, Warranty & Service, Projects, Field Visits, Call leads (new since you last opened that screen, made by others) and Attendance (leave requests waiting). Opening the screen clears the number. Follows the branch at the top.
- **Pop-ups don't close by mistake**: if you typed or chose something and tap outside, it asks "Close without saving?" (Keep editing / Yes, close). Nothing typed → closes as before. Bills keep their own Save / Draft / Discard question.
- **Make a project** from a **Service ticket** (customer, address, work details, charges, engineers and ticket photos) and from a **Site visit** (customer / lead, purpose, outcome, notes and visit photos) — same as from a Lead. A second tap opens the same project.
- **Payroll — statutory deductions**: per person PF (12% of basic up to ₹15,000, company 12%), ESI (0.75% / company 3.25%, only up to ₹21,000 salary), Professional Tax (Tamil Nadu half-year slabs, monthly share or Sept / March), TDS (estimate from salary — new / old regime — or a fixed monthly amount). Shown on slips (with the company share) and in a new Payroll column and total. **⚙ Deduction rates** (Super Admin) to change rates and PT slabs.
- **New user / edit user**: "🏦 Salary bank account & deductions" — account holder, bank, account number, IFSC, UPI, PAN, UAN, ESI number (IFSC / PAN / account number checked). The slip shows "Pay to … A/c ••••1234".

## Version 51 — Bulk WhatsApp gets its own menu page

- **Bulk WhatsApp** is now a separate item in the menu (📣 icon, right after WhatsApp) for Super Admin, Admin and staff with the "Bulk WhatsApp" feature. The 📣 Bulk button on WhatsApp opens the same page.
- New page design: green hero banner with "＋ New campaign", a round chart of all results (replied / read / delivered / sent), **quick picks** — Follow up open leads, Hot leads only, Offer to all customers, Paste a list — that open the wizard with people already chosen, totals, and campaign cards with filters (All / Sending / Done / Stopped).

## Version 50 — WhatsApp header fix

- With a long branch name (e.g. "Rago Infotech numbers") the WhatsApp header buttons (＋ Chat, 📣 Bulk, ⚙ Setup) were pushed out of view. They now move under the title, and the long name is shortened with "…".

## Version 49 — Bulk WhatsApp (campaigns)

- **WhatsApp → 📣 Bulk** opens Bulk WhatsApp: totals (campaigns, sent, delivered %, read %, replied %, Meta charges) and a card per campaign with a live progress bar and a Sent → Delivered → Read → Replied funnel.
- **＋ New campaign** in 3 steps with a live phone preview:
  1. **Who gets it** — Leads (stage chips, source chips, priority), Customers (all or by area) or Paste numbers / upload CSV ("name, number" per line). Live count; duplicates, wrong numbers and people who said STOP are removed automatically.
  2. **Message** — approved template (fill the blanks; `{name}`, `{first}`, `{company}` become each person's details; header photo when the template needs one) or a free message with photo (only reaches people who messaged in the last 24 hours — WhatsApp's rule).
  3. **Send** — campaign name, people, approx. Meta charge, time to send, **send now or schedule**, and **send a test** to your own number first.
- Sending runs in the background at about 3 messages a second. Each message appears in that person's WhatsApp chat and in the lead's activity; replies come into chats as usual.
- **STOP opt-out**: anyone who replies STOP is never messaged by a campaign again (START turns it back on).
- Per campaign: **View people** (round chart + ticks: Sent / Delivered / Read / Replied / Failed, filter, open chat), **Pause / Resume / Stop**, **Retry failed**, and **Follow up non-repliers** (a new campaign to those who didn't reply).
- Who can use it: Super Admin, Admin, and staff given the new **"Bulk WhatsApp"** feature in Team. Campaigns follow the branch chosen at the top.
- If Meta reports a token / spam / rate-limit problem, the campaign pauses itself so a person can check.

## Version 48 — Round and line charts (Dashboard, Billing, Deal Flow)

- **Dashboard**: line chart "Tickets · last 14 days" (opened vs finished), round chart "Open tickets now" (New, Assigned, On-process, Work pending, Awaiting payment), line chart "Money collected · last 14 days" (for people who can see charges), and "Issue types" as a round chart.
- **Billing**: line chart "Last 6 months" (sales, money received, purchases), round charts "Money to collect · by age" (0–30, 31–60, 61–90, over 90 days) and "Received this month · by mode" (Cash, UPI, Bank…).
- **Deal Flow (sales)**: line chart "New leads · last 8 weeks" (and how many were won), round charts "Open pipeline" by stage and "Lead sources".
- Hover (computer) or tap (phone) on a line chart shows the day's numbers; tap a legend row on a round chart to see that part in the middle. Round charts show at most 5 parts (smaller ones go into "Other"), and every part's value and % is written in the legend.
- Colour-blind-safe colours, light and dark mode; all charts follow the branch chosen at the top.

## Version 47 — Vendor in the new Warranty & Service case

- The **＋ New case** form now has **3 · W&S vendor**: "Keep with us for now" or "Give to vendor now".
- Give to vendor: search existing W&S vendors (name, company, phone; shows how many items each is holding) or tap **＋ New vendor** (name, phone, company, what they handle). A vendor phone that already exists reuses that vendor.
- Optional docket / ref no. and "given on" date. The case starts as **With vendor** and shows in the vendor's holding count.
- **Service / Warranty** choice on the product step.

## Version 46 — New Warranty & Service case from the office

- **＋ New case** button on Warranty & Service: when a customer brings a product to the office, open a case without a service ticket.
- **Customer**: search existing customers (name, phone, area) or tap **＋ New customer** (name + phone; company and address optional). A phone number that already exists uses that customer — no duplicates.
- **Product**: item, brand/model, serial no., qty, photos (optional) and problem / accessories note.
- The case gets a WS number, appears under **New** and follows the normal flow (vendor, ready, return). Only staff with Warranty access can open cases.
- Staff report leave test and attendance-start fix in tests.

## Version 45 — Staff report, follow-ups, holidays and chat by branch

- **Staff report**: choosing a branch at the top now lists all its staff, including **service engineers** who have no branch set but work on that branch's jobs, and engineers paid by that branch. The staff drop-down refreshes when the branch changes. Leads, quotations, invoices, calls, services and money collected count only that branch's work.
- **Leave / absent** in the staff report now uses the same rules as the Attendance screen: approved leave, days not checked in, holidays and week offs. New "Leave / absent" column; the person's attendance list shows each day (Present, Late, Leave, Absent, Holiday, Week off).
- **To-do → lead follow-ups** (Super Admin) show only the chosen branch's leads.
- **Holidays per branch**: each day can be for all branches or one branch ("Applies to"). The list and the attendance calendar use the person's own branch holidays.
- **Team chat** follows the branch: lead and project chats by their branch, direct and group chats by the people in them. "All Staff" always shows.
- **Dashboard** engineer workload counts only the chosen branch's jobs.

## Version 44 — Every screen follows the top branch, nicer Staff phones

- **Call leads → Staff phones**: each person is now a clean card (name, role, branch, SIM choice) with each phone on its own line (model, SIM, last sync, remove). Only staff of the branch chosen at the top are listed.
- **Projects** list shows only projects of the chosen branch.
- **WhatsApp** shows only the numbers (and chats) of the chosen branch; numbers with no branch still show. The header shows the branch name.
- **Leave requests (team view)**, **Field team board** and the **customer picker** also follow the top branch.
- Team circles show proper letters (e.g. "AK", not "A9").
- To-do, notes, alerts, team chat and holidays stay company-wide / personal by design.

## Version 43 — Staff detail report, top-only branch filter, smarter Rago Help

- **Rago Help** is smarter: many more topics with numbered steps, understands spelling mistakes and short words (bill, quote, salary, bus tiket…), suggests topics for the screen you are on, **👉 Show me** opens the screen and highlights the button, and **📊 Today summary / This month summary / Who is late today** answer with live numbers.
- Staff report one-person detail, money collected, and the single top branch filter (see below).

## Version 42 — Yellow & ash again, new logo, Staff report, Bike / Bus travel, two packages

**Look** — back to the first Rago **yellow and ash** look everywhere (CRM, sign-up page, Console, invoices, emails). The glass designs are removed. The **logo** is now a yellow feather with an ash "Rago" (app icon, login, website).

**Staff report** (menu → Staff report; for Super Admin, Admins and people with Dashboard / Team attendance)
- Pick Today / This week / This month / Last month or any dates.
- For every person: new leads, follow-ups, quotations (and ₹), invoices (and ₹), calls (and minutes), service tickets made, services done, field visits, km, travel claim, days present and late. Totals at the top.
- **History ›** shows everything one person did, day by day (leads, follow-ups, bills, calls, ticket updates, visits, attendance).
- **🖨 Print** for the whole team or for one person's history.

**Field sales**
- At **Check in**: choose **🏍 Bike** or **🚌 Bus**. Bus asks for the **ticket amount** and a **ticket photo**.
- Bike km × ₹/km = **petrol**; bus tickets = **bus fare**; both make the day's **travel claim**. Bus trips are not counted as petrol km.
- **End day**: enter the **km noted on the bike meter** (optional) and, if going back by bus, the return ticket.
- The day shows **map km vs km noted by hand**; a difference of **5 km or more is flagged ⚠**. Admins can correct the noted km (＋ Add km).
- Field month report and Staff report show petrol, bus fare and total travel.

**Staff report — one person in detail** — pick a person in the **Staff** box (or tap **Details ›**): days present / late / leave, services done (and amount billed), **money collected** (cash and other), invoices and quotations (count, ₹ and the full list), leads, follow-ups, calls, field visits, km and travel claim — with lists of services, money collected, bills, attendance days and field days. **🖨 Print** prints all of it with a signature line. The team table also shows **Collected ₹**.

**One branch filter — only at the top** — the 🏢 branch button at the top now controls the whole CRM: dashboard, customers, leads, services, billing, payments, payroll, attendance (MD overview, board, report), team, calls, field sales, warranty and the staff report all show only the chosen branch. The branch tiles / selectors inside the screens are removed. (Holidays are the same for all branches.)

**Two packages from the same code**
- **rago-crm-heaven** — for Heaven Automation & G Media (your existing data). `SAAS=0`: no sign-up page, no Console/Companies, no plans; everything is on. `COMPANY_NAME=Heaven Automation`, `BRANCHES=Heaven,G Media` (only used on a brand-new database — existing data is never changed).
- **rago-crm-sale** — for selling Rago CRM module-wise (sign-up, 7-day trial, plans, Razorpay, Console). `COMPANY_NAME=Rago Infotech`.

## Version 41 — Automatic 001 numbers, ₹100 Attendance, full trial for added companies

**Automatic numbers (no typing)**
- Invoice, quotation, proforma, challan, credit note and purchase numbers are made automatically: **INV-001, QT-001, PI-001, DC-001, CN-001, PUR-001**.
- Each **branch has its own series** (branch 1 INV-001…, branch 2 also INV-001…), and each document type has its own series.
- The editor shows the next number at the top (it can't be typed). The prefix (INV-, QT-…) and starting number can still be set by the Super Admin in Billing → Settings.
- Purchases: the **vendor's bill number** is shown only inside the opened bill, not in the lists.

**Prices**
- Attendance & Payroll: **free for up to 5 users**; above 5 users **₹100 per user per month**. Other modules ₹199; whole CRM ₹499. Shown on the sign-up page, Choose plan screen and the website.
- Render variable `PRICE_ATTENDANCE` (default 100).

**Companies you add from Rago Console / Companies** now start with the **7-day trial with everything on** (before, they got only Attendance & Payroll).

**Fixes** — sign-up page and Console were unreadable when the computer/phone is in **dark mode**; they now always use the light glass style.

## Version 40 — Red Glass design

The whole app now has the **Rago Red Glass** look (like the sample video, in Rago red and ash):
- Glowing red-to-ash background, **dark glass sidebar** (on computers it now shows names, a Rago CRM title and a plan card), a full-width **glass top bar**, and one **frosted panel** holding white glass cards. On phones: a glass top bar and a glass bottom menu.
- **Smooth animations**: each screen's cards fade and slide in one after another; tiles lift on hover; buttons and menu items move slightly when you point at them. Turned off automatically for people who choose "reduce motion" on their phone.
- The **login screen**, **sign-up page** and **Rago Console** use the same glass style. Pop-up windows stay solid white so forms are easy to read. Dark mode keeps working.
- Website: the **Rago CRM page** (rago-crm.html) has the same red glass design with floating, animated cards. The rest of the website is unchanged.

Nothing else changed — all features work as before.

## Version 39 — Rago red look, GST number, fuller Console, clean new installs

**Rago red & ash look** — the app, sign-up page and Console now use the Rago Infotech colours (red #e3262b and ash grey), the same as the website. The help **?** button is ash and sits above the red **+** button on phones.

**GST number (GSTIN)**
- Sign-up page: optional **GST number** field (checked for a valid GSTIN).
- Choose plan / Pay screen: **🧾 GST bill details** — business name, GSTIN, billing address. Saved for next time and sent with the Razorpay payment.
- The Console shows the company's GSTIN and each payment's GST amount.

**Rago Console — company details**
- **Plan & trial**: Free trial / Paid / Trial ended, start → end date, days left with a bar, users active/allowed, branches used/allowed, monthly value, total paid, modules on, plan chosen at sign-up.
- **Usage**: last active (and who), last login, active users today · 7 days · 30 days, logins in 30 days.
- **Staff**: total, active, switched off, count by role.
- **Data**: leads, customers, quotations, invoices (this month and amount), tickets, products, attendance, field visits, calls.
- **Payments** list, and Call / WhatsApp / Email buttons. The company list shows "Trial · X days left" and "Ended → Free".

**Branches**
- A brand-new install starts with **one branch named after your company** (Render variable `COMPANY_NAME`, default "Rago Infotech"), not "Heaven" and "G Media". Existing data is not changed.
- Profile → **Branches**: tap ✎ to **rename** a branch, ✕ to remove it.
- Setting `COMPANY_NAME` in Render also renames your own company (company #1).

**Fixes** — the "All branches" button no longer covers "Say a reminder" on the to-do page.

**Invoice + email after payment**
- Every Razorpay payment gets an **invoice number** like `RAGO/2026-27/0001` (new series every financial year from April).
- Invoice page: Rago Infotech details and GSTIN, customer name, GSTIN and address, plan, users, months and period, SAC code, **CGST + SGST** (same state) or **IGST** (other state, from the customer's GSTIN), total paid. Print / Save PDF.
- An **email goes to the customer** (company email + Super Admin) with the invoice number, plan details and a private link to the invoice. No login needed for the link.
- Customers see all invoices in **Profile → Plan → Invoices**. The Console shows each payment's invoice with **Invoice** and **Resend email** buttons.

**Plan ending reminders**
- **4 days before** a plan or trial ends: an email + an in-app notification, and a **pop-up in the CRM** (once a day) for the Super Admin and Admins with a **Renew now** button.
- When it **has ended**: one more email + notification. The Console Activity shows each reminder.

**Render → Environment for emails and invoices**
- Emails are sent with the **Brevo key saved in your own company** (Rago CRM → Profile → Email → Brevo). In Brevo, verify the sender email.
- `MAIL_FROM` — the sender email (default `LEGAL_EMAIL`, else ragoinfotech@gmail.com). It must be verified in Brevo.
- `LEGAL_NAME`, `LEGAL_ADDRESS`, `LEGAL_GSTIN`, `LEGAL_EMAIL`, `LEGAL_PHONE` — printed on every invoice. With `LEGAL_GSTIN` set, the title becomes **Tax Invoice**.
- Optional: `INVOICE_PREFIX` (default RAGO), `INVOICE_SAC` (default 997331 — confirm with your auditor), `REMIND_DAYS` (default 4), `APP_URL` (default https://app.ragoinfotech.com).
- If you are not GST registered, set `PLAN_GST` to 0 so no GST is charged.

## Version 38 — Branch switcher on top, one branch per company, Razorpay payments

**Branch switcher (like "Change company" in Swipe)**
- A **🏢 All branches ▾** button at the top. Choose a branch and every screen (dashboard, leads, services, billing, attendance, payroll, warranty, reports) shows only that branch. The choice is remembered.
- Only for users who see all branches (Super Admin / admins without a fixed branch), and only when the company has 2 or more branches. Staff tied to one branch always see their own branch.

**One branch per company**
- A client company can create **1 branch**. Trying to add a second shows "Your plan includes 1 branch. To add another branch, contact Rago Infotech."
- Rago Console → company → Plan → **Branches**: raise it for that company (for example 2 or 3).
- Your own company (Rago) has no limit. Render variable `BRANCH_LIMIT` changes the default.

**Razorpay — pay inside the app**
- Profile → Plan / "Choose plan" / "Renew plan": choose modules, users and **1, 3, 6 or 12 months**. It shows the price + GST 18% and a **🔒 Pay ₹…** button (UPI, cards, net banking).
- When payment succeeds the plan switches on at once: Paid, the chosen modules and users, paid till date. Paying again adds to the end date.
- Safe: the amount is worked out on the server, each payment is checked with Razorpay's signature, the same payment can't be counted twice, and only the Super Admin can pay.
- You get a "💰 Payment received" notification. The Console shows every payment in Activity.
- If Razorpay keys are not set, the app shows the WhatsApp / Email renew buttons instead (as in V37).

**Render → Environment (add these — never paste them in chat or GitHub)**
- `RAZORPAY_KEY_ID` — from Razorpay Dashboard → Account & Settings → API Keys (starts with `rzp_live_`, or `rzp_test_` for testing)
- `RAZORPAY_KEY_SECRET` — shown once when you generate the key
- `RAZORPAY_WEBHOOK_SECRET` — any strong password you choose, and the same one in Razorpay → Webhooks
- Optional: `PLAN_GST` (default 18; set 0 if you don't charge GST), `BRANCH_LIMIT` (default 1)

**Fixes (V38.1)**
- A branch saved on a phone from another company no longer leaves the first screen empty.
- When a paid plan ends, the strip says "Your plan has ended" (not "free trial").
- Admins see "Only the Super Admin can pay" instead of a Pay button.

**Razorpay webhook** (so the plan switches on even if the customer closes the app during payment)
- Razorpay Dashboard → Account & Settings → Webhooks → Add new webhook
- URL: `https://app.ragoinfotech.com/webhook/razorpay` (or your onrender.com address + `/webhook/razorpay`)
- Secret: the same as `RAZORPAY_WEBHOOK_SECRET` · Events: `payment.captured` and `order.paid`

## Version 37 — Sell module-wise: plans, 7-day trial, Rago Console, help bot

**Prices (per user per month, GST extra)**
- One module: ₹199. Whole CRM (Leads, Service, Billing, Attendance, Field Sales): ₹499. Picking 3 or more modules never costs more than ₹499.
- Free plan: Attendance for up to 5 users, free forever.
- WhatsApp & Mail is a future **add-on** — it is not part of the whole CRM. The owner can switch it on by hand from the Console.
- Only **one Super Admin** per company.

**Sign up from the website** — `/signup`
- Customer picks Free, some modules, or the whole CRM, and the number of users, and creates their own company and login.
- **Every new company gets 7 days with all features on.** What they chose is saved and offered when the trial ends.
- After 7 days: Leads, Billing, Service and Field Sales lock (data is kept). Attendance stays free for 5 users. The Super Admin sees a "Renew plan" screen with the price, and can send the plan on WhatsApp or email to Rago until online payment is connected.

**During the trial / free plan**
- Quotations and invoices print with a light **"RAGO CRM" watermark** and a small "Made with Rago CRM" line at the bottom.
- A trial strip ("X days left — Choose plan") and a small Rago CRM card show on the dashboard and to-do for the Super Admin and Admins.
- Rago's own company never sees these.

**Rago Help** — the round **?** button at the bottom right. Tap a topic or type a question ("how to make invoice") and it explains the steps and opens the right screen. It works without the internet or any AI service.

**Rago Console** — `/console` (Rago owner login only)
- Every company: plan, users, last seen, sign-ups, logins, activity, monthly revenue.
- Change a company's plan, modules, users and paid-till date; pause, activate or delete.

**Render environment (optional)** — `PRICE_MODULE` (199), `PRICE_ALL` (499), `FREE_USERS` (5), `TRIAL_DAYS` (7), `TRIAL_SEATS` (50).

**Website** — new page `rago-crm.html` with modules, prices and sign-up buttons; "Rago CRM" link added to the menu and footer of every page.

## Version 36 — Ready for the stores: legal pages, delete account, Play Store app

- **Legal pages in Rago Infotech's name** (needed by Google Play, App Store and Razorpay):
  - /privacy (explains every app permission), /terms, **/refund** (cancellation and refund, new), /data-deletion and **/contact** (new). No prices are written on them.
  - Company details are set in Render Environment and can be changed without code: `LEGAL_NAME`, `LEGAL_ADDRESS`, `LEGAL_EMAIL`, `LEGAL_PHONE`, `LEGAL_GSTIN`.
- **Profile → Delete my account** (required by both stores):
  - Staff: the login is removed at once and name, phone, email and photo are erased. Their work records stay with the company as "Deleted user".
  - A company's Super Admin: deletes the whole company. Logins stop at once, and you (owner) delete it for good from **Companies**.
  - Your owner account can't be deleted by mistake.
- **Rago CRM app 4.0**, two versions from the same code and key:
  - **Play Store version** `com.ragoinfotech.crm` (AAB file): no call-log permission, newest Android target (15), screen fits the new edge-to-edge Android.
  - **Website version** `com.ragoinfotech.calls` (APK, inside this zip at `public/app/rago-calls.apk`): everything including Call leads.
- **Fast start with many companies:** the server opens straight away and updates other companies' tables in the background, only when the table design changed (and also on a company's first request after an update).

## Version 33 — Missed calls in Call leads
- **Call leads → 📵 Missed — call back** tab lists missed and rejected calls from the tracked SIM, whatever the call length. The number on the tab counts calls nobody has called back yet.
- Each missed call shows how many times that number missed you, with **📞 Call**, **✓ Called back** (marks every missed call from that number) and **＋ Add to leads**.
- A later call of the set length with that number marks the missed call as called back automatically. A missed call from an existing lead is also written in the lead's history.
- The phone gets a "📵 Missed calls — tap to call back" notification.
- **⚙ Call settings** has a new **Missed calls** switch (on by default).
- The Call leads report and print-out show missed calls and how many weren't called back. "Calls" and talk time count answered calls only, and so does the Staff report.
- **Needs the Android app update:** app version 4.0 skips missed calls on the phone, so it never sends them. The app must send call-log types 3 (missed) and 5 (rejected) whatever their length, with `direction: "missed"` / `"rejected"` (or the raw `type`). The server already accepts them.

## Version 33.1 — iPhone chat typing fix
- Team chat (and WhatsApp chat) on iPhone: the chat screen no longer jumps up and down while typing. It now follows the visible screen area above the keyboard, both its top and its height, and the page behind it can't scroll.
- The message box grows smoothly line by line instead of resizing on every key.

## Version 33.2 — Re-allocate tickets in Pending, Billing and Payment
- Tickets in **Work Pending**, **Billing**, **Awaiting Payment** (and On-Process) have a **Re-allocate** box: choose the new technician / helper, then tap **Update ticket**. The app asks you to confirm first.
- **🔁 Update ticket · move to Assigned** moves the ticket back to **Assigned**. This works for a new technician and also for the **same technician and helper** (e.g. a Billing job where the same person must go back). The same people get a "🔁 Job sent back to you" notification.
- For a new technician, the ticket shows in their My Jobs to start. It shows in their My Jobs to start, and the notification tells them it was re-allocated.
- The earlier person's work is kept on the ticket under **🔁 Earlier allocations**, one card per earlier person: status at the time, work started / done, payment type, cash collected, bank transfer, charges, handed-to-office amount, bill state / number, pending reason, note and that round's photos (including the bank screenshot and report book). Office staff and the new technician both see it.
- Money is never lost: cash collected adds up across allocations, and a later bank transfer now **adds** to the earlier one instead of replacing it. Money still due from earlier rounds can be settled with **Payment received**. The office's quotation / bill is kept.
- The main photo sections on the ticket show only the current technician's photos. A report-book photo, if required, must be from the current allocation.

## Version 34 — Follow-ups not done, Super Admin login from Render
- **⏰ Follow-ups not done** (top of **To-do** and **Leads**). The Super Admin, and anyone with "all leads", sees every employee:
  - how many follow-ups are **late** and the most days late,
  - how many are **due today**,
  - open leads with **no follow-up date that nobody updated** for 3 / 7 / 15 / 30+ days, and the longest time without an update.
  - **Details ›** shows one employee's list. Each lead shows its follow-up date, days late, and "last update N days ago by …"; tap it to open the lead, 📞 to call.
- **Every user** sees the same banner and list for **their own** leads only ("Your follow-ups not done").
- A follow-up counts as done when the lead gets a new follow-up date, a note, or moves to another stage. Won / lost leads are left out.
- **Login from Render:** Render → Environment → `ADMIN_USERNAME` (default `admin`) + `ADMIN_PASSWORD`. After a restart with a new password (or a new username), you log in with exactly those two:
  - whoever already has that username becomes Super Admin with that password;
  - if nobody has it, the Super Admin's username is changed to it.
  - The Render log shows the exact username: `Super Admin login set from Render → username: …`.
  - Before, if another user already had "admin", only the password changed and the Super Admin kept their old username, while the log still said "admin".

## Version 35 — Issues → ⏰ Not done
- **Issues** is now in everyone's menu. Its first tab, **⏰ Not done**, lists everything that should be finished but isn't:
  - 🔴 lead follow-ups late, 🟡 follow-ups due today,
  - 📝 **scheduled to-dos** (voice messages and tasks) past their time and not ticked — including ones the Super Admin gave to someone ("given by …"),
  - 📁 **assigned project tasks** past their due date,
  - 📍 **planned site visits** whose day has passed without a check-in,
  - 💤 open leads with no follow-up date that nobody updated for 3 / 7 / 15 / 30+ days.
- **Super Admin** sees the whole team: a **By employee** table (follow-ups late, due today, leads not updated, to-dos late, project tasks late, visits missed, most days late) and **Details ›** for one person.
- **Everyone else** sees only their own work. Each item shows how many days late it is; tap it to open, or tick **✓ Done**.
- The yellow **⏰ Not done** banner on To-do and Leads counts all of these and opens this tab.
- The old material issues are still there in the **🚨 Material** tab (for the Super Admin, engineers and service staff).

## Version 35.1 — Employee filter on Issues → Not done
- The Super Admin now has an **Employee** dropdown at the top of **Issues → ⏰ Not done**. Pick a name to see only that person's late follow-ups, to-dos, project tasks and missed visits; **✕ Clear** (or "All employees") shows the whole team again.
- Staff don't see the dropdown — they only ever see their own work.

## Version 36 — Clear call logs (Super Admin only)
- On **Call leads**, the Super Admin gets a **🗑 Clear** button. Choose which list (this tab, any tab, or all tabs), which employee (or all staff) and how old (any date, 7 / 30 / 90 days, 6 months, 1 year). It shows how many calls will go, then asks once more before clearing.
- The Super Admin can also delete a single call with the 🗑 at the end of its row.
- It follows the branch chosen at the top. Leads already made from those calls stay.
- Cleared calls are remembered, so the phone app's next sync does not bring them back.
- Nobody else can delete calls — staff still use **Ignore** (the Super Admin approves).
