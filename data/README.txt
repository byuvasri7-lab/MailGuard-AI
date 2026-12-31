MailGuard AI - டம்மி டேட்டா

data/emails.csv        600 மாதிரி email (safe, spam, phishing - தலா 200)
data/scan_history.csv  50 மாதிரி scan history
mailguard.db           ஏற்கனவே நிரப்பப்பட்ட SQLite database
seed_db.py             CSV -> database (python seed_db.py)
generate_data.py       CSV-ஐ மீண்டும் உருவாக்க (python generate_data.py)

பயன்படுத்த: mailguard.db-ஐ backend folder-ல் வைக்கவும்.
கவனம்: seed_db.py அதே id உள்ள scan_history rows-ஐ மாற்றி எழுதும். Demo database-ல் மட்டும் இயக்கவும்.

இவை எல்லாம் செயற்கையான டேட்டா. இதில் train செய்தால் accuracy மிக அதிகமாக (பொய்யாக)
தெரியும். Final report-க்கு உண்மையான public dataset பயன்படுத்தவும்.
