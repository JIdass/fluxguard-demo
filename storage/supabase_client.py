import os
from supabase import create_client, Client

def get_supabase() -> Client:
    url = os.environ.get("NEXT_PUBLIC_SUPABASE_URL")
    key = os.environ.get("NEXT_PUBLIC_SUPABASE_ANON_KEY")
    if not url or not key:
        # Fallback para desenvolvimento local se necessário
        raise ValueError("Supabase credentials not found in environment variables")
    return create_client(url, key)
