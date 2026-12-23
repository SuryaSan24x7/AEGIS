REVOKE ALL PRIVILEGES ON TABLE public.waitlist_signups FROM PUBLIC, anon, authenticated;
GRANT INSERT (email) ON TABLE public.waitlist_signups TO anon, authenticated;
GRANT ALL ON TABLE public.waitlist_signups TO service_role;