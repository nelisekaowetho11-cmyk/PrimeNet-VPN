PRIMENET PANEL - COMPATIBILITY PATCH

Files in this bundle
--------------------
app.py                 Updated from the uploaded app (4).py
                       Includes Custom Message to Customer fields in Manual,
                       Clipboard and JSON creation, editing on the account
                       details page, and custom_message in the client API.
                       Also supplies the required client_devices.name on
                       direct account creation.

database.py            Updated SQLite/PostgreSQL database layer. Prefers
                       Psycopg 3 (matching psycopg[binary] in requirements),
                       supports psycopg2 as a fallback, migrates legacy device
                       rows with a non-empty required name, and adds the
                       accounts.custom_message column without dropping tables.

requirements.txt       Runtime dependencies matching the current app and the
                       Psycopg 3 driver.

tests/test_database.py Local SQLite migration/registration/session tests.

BEFORE DEPLOYING
----------------
1. Keep the existing Render PostgreSQL database. Do NOT delete, reset, or
   replace it.
2. In GitHub, replace app.py and database.py with the two files in this ZIP.
3. Keep the other project files, especially vpn_config.py. This bundle does
   not replace vpn_config.py.
4. requirements.txt is included to use psycopg[binary] (Psycopg 3). Keep any
   additional dependency your own vpn_config.py may require if it is not
   already in this file.
5. Keep your existing Render environment variables, including DATABASE_URL,
   SECRET_KEY, ADMIN_USER and ADMIN_PASS. Do not paste secrets into GitHub.
6. Keep the existing Render build command:
       pip install -r requirements.txt
   and start command:
       gunicorn app:app --bind 0.0.0.0:$PORT

LOCAL CHECKS PERFORMED
----------------------
- Python syntax compilation passed for app.py and database.py.
- Three SQLite tests passed, including a simulated pre-existing
  client_devices table where name is NOT NULL and has no default.
- The test checks that legacy device migration succeeds, a second migration
  does not duplicate the device, device registration/session data works, and
  the custom message is returned by the database session helper.
- Static checks confirmed that the account INSERT placeholder count matches
  its parameters and that the three creation forms and client API contain
  custom_message.

IMPORTANT LIMITATION
--------------------
These checks were run locally with SQLite. This environment could not connect
to your live Render PostgreSQL database, so a successful live PostgreSQL
 deployment cannot honestly be guaranteed from here. The package is aligned
 with the PostgreSQL driver declared in requirements.txt and fixes the exact
 NOT NULL device-name insertion error shown in your Render log, but Render's
 next deployment log is the final verification against your actual schema.

ANDROID APP NOTE
----------------
The panel now sends custom_message from the trial activation, config and
status API responses. For the customer to see the message on screen, the
Flutter app must read that JSON field and display it. This ZIP does not include
or change the Flutter Android source files.
