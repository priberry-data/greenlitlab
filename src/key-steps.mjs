// What to do by hand when a Supabase key that skips every rule has got out. Making a new key does not stop the old one:
// an old-style key works until the legacy keys are disabled, and that turns the old anon key off with it.
export const SERVICE_ROLE_STEPS =
  "In Supabase → Project Settings → API Keys, today: 1) create a new secret key and a publishable key; 2) put the secret key in your server code and the publishable key in the app, and publish; 3) check that the app works; 4) switch off the old key. For an old-style key (it starts with eyJ) that means disabling the legacy keys, which turns off the old anon key too, so do steps 2 and 3 first. The leaked key works until step 4. If someone is using it now, do step 4 at once: your app is then down until step 2 is done.";
