"""Mail engine (founder pack doc 21 §6): one process owning everything mail-related.

Not a mail server: it never accepts mail for the customer's domain or relays for others.
ME-1/ME-2 = settings, outbound sender, test mail, delivery log. Inbound / sync / SNMP come later.
"""
