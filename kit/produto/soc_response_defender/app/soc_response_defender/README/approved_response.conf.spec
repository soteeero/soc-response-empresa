[general]
index = <string>
* Index that holds the requests and the agent results (the "mailbox" between Splunk and the agents).
* Default: approved_response

identity_agent = <string>
* Host name of the response agent that runs the Active Directory actions (for example a
* management server with RSAT, or a domain controller). Required for disable_user and enable_user,
* unless the analyst fills in the Agent field of the action.
* Default: (empty)

wait_seconds = <integer>
* How long the action waits for the agent result before adding the "waiting" note (0 to 600).
* The agent polls every minute. Default: 150

file_path_regex = <regular expression>
* Files that the quarantine and restore actions accept. The agent applies its own allow list too.
* Default: only files directly in C:\Users\<user>\Downloads

investigation_regex = <regular expression>
* Accepted format for the optional Investigation field. Default: ^[A-Z]{1,10}-\d{1,10}$

verify_ssl = <boolean>
* Only used when the action cannot load splunkd's own Python REST helpers. Default: 1
