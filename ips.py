def block_ip(ip, blocked_list):
    blocked_list=[10.0.0.1]
    if ip not in blocked_list:
        blocked_list.append(ip)
    return blocked_list
    