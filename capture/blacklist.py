# capture/blacklist.py
# Simple in-memory blacklist for countries
# In production, you'd store this in database or config file

BLACKLISTED_COUNTRIES = {
    'China',
    'Russia',
    'North Korea',
    'Australia'
    # Add more countries as needed
}

def is_country_blacklisted(country):
    """Check if a country is blacklisted"""
    if not country:
        return False
    # Case-insensitive matching
    country_lower = country.strip().lower()
    blacklisted_lower = {c.lower() for c in BLACKLISTED_COUNTRIES}
    return country_lower in blacklisted_lower

def add_to_blacklist(country):
    """Add a country to blacklist"""
    if country:
        BLACKLISTED_COUNTRIES.add(country.strip())

def remove_from_blacklist(country):
    """Remove a country from blacklist"""
    if country:
        BLACKLISTED_COUNTRIES.discard(country.strip())

def get_blacklisted_countries():
    """Get all blacklisted countries"""
    return list(BLACKLISTED_COUNTRIES)
